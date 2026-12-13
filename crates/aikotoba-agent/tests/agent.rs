use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aikotoba_agent::clipboard::MemoryClipboard;
use aikotoba_agent::device::MemoryDeviceKeys;
use aikotoba_agent::protocol::*;
use aikotoba_agent::{Agent, Client, Service, ServiceOptions};
use aikotoba_core::{KdfParams, Vault};

const FAST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };
const MASTER: &str = "master-password-1";

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    clipboard: MemoryClipboard,
    device: MemoryDeviceKeys,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    Vault::create(&path, MASTER, FAST).unwrap();
    Fixture { _dir: dir, path, clipboard: MemoryClipboard::default(), device: MemoryDeviceKeys::default() }
}

impl Fixture {
    fn service(&self) -> Service {
        Service::new(
            &self.path,
            ServiceOptions {
                clipboard: Box::new(self.clipboard.clone()),
                device: Box::new(self.device.clone()),
                allow_shutdown: true,
            },
        )
    }
}

fn ok(r: Reply) -> Reply {
    if let Reply::Error { code, message } = &r {
        panic!("unexpected error {code:?}: {message}");
    }
    r
}

fn err(r: Reply) -> ErrorCode {
    match r {
        Reply::Error { code, .. } => code,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn add_login(s: &mut Service, title: &str, url: &str, user: &str, pw: &str) -> String {
    match ok(s.handle(Request::Add {
        entry: EntryInput {
            title: title.into(),
            url: Some(url.into()),
            username: Some(user.into()),
            secret: Some(Secret::new(pw)),
            ..Default::default()
        },
    })) {
        Reply::Added { id } => id,
        other => panic!("{other:?}"),
    }
}

#[test]
fn unlock_crud_and_lock() {
    let f = fixture();
    let mut s = f.service();
    assert_eq!(err(s.handle(Request::List { query: String::new() })), ErrorCode::Locked);
    assert_eq!(err(s.handle(Request::Unlock { password: Secret::new("nope") })), ErrorCode::WrongPassword);
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    let id = add_login(&mut s, "GitHub", "https://github.com", "vu", "pw-1");
    ok(s.handle(Request::Edit { id: "github".into(), changes: EditInput { username: Some("vu2".into()), ..Default::default() } }));
    match ok(s.handle(Request::Get { query: "git".into() })) {
        Reply::Entry { entry } => {
            assert_eq!(entry.summary.id, id);
            assert_eq!(entry.summary.username.as_deref(), Some("vu2"));
            assert_eq!(entry.secret.unwrap().as_str(), "pw-1");
        }
        other => panic!("{other:?}"),
    }
    ok(s.handle(Request::Lock));
    assert!(s.is_locked());
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    ok(s.handle(Request::Remove { id }));
    match ok(s.handle(Request::List { query: String::new() })) {
        Reply::Entries { entries } => assert!(entries.is_empty()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn copy_clears_clipboard_and_auto_lock() {
    let f = fixture();
    let mut s = f.service();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    add_login(&mut s, "Bank", "https://bank.example", "vu", "s3cret");
    ok(s.handle(Request::Copy { query: "bank".into(), field: Field::Password }));
    assert_eq!(f.clipboard.0.lock().unwrap().as_deref(), Some("s3cret"));
    s.tick();
    assert!(f.clipboard.0.lock().unwrap().is_some(), "not cleared too early");
    s.backdate_activity(31);
    s.tick();
    assert!(f.clipboard.0.lock().unwrap().is_none(), "cleared after 30 s");

    // Something else copied in the meantime is left alone.
    ok(s.handle(Request::Copy { query: "bank".into(), field: Field::Username }));
    *f.clipboard.0.lock().unwrap() = Some("user's own text".into());
    s.backdate_activity(31);
    s.tick();
    assert_eq!(f.clipboard.0.lock().unwrap().as_deref(), Some("user's own text"));

    assert!(!s.is_locked());
    s.backdate_activity(10 * 60 + 1);
    s.tick();
    assert!(s.is_locked(), "locks after 10 idle minutes");
}

#[test]
fn touch_id_rules() {
    let f = fixture();
    let mut s = f.service();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    ok(s.handle(Request::TouchIdEnable));
    assert_eq!(f.device.keys.lock().unwrap().len(), 1);
    ok(s.handle(Request::Lock));
    ok(s.handle(Request::UnlockWithTouchId));
    assert!(!s.is_locked());

    // A cancelled prompt does not unlock.
    ok(s.handle(Request::Lock));
    *f.device.approve.lock().unwrap() = false;
    assert_eq!(err(s.handle(Request::UnlockWithTouchId)), ErrorCode::WrongPassword);
    *f.device.approve.lock().unwrap() = true;

    // A password unlock replaces the Touch ID key.
    let before: Vec<String> = f.device.keys.lock().unwrap().keys().cloned().collect();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    let after: Vec<String> = f.device.keys.lock().unwrap().keys().cloned().collect();
    assert_eq!(after.len(), 1);
    assert_ne!(before, after, "device key rotates on password unlock");
    ok(s.handle(Request::Lock));
    ok(s.handle(Request::UnlockWithTouchId));
    ok(s.handle(Request::Lock));

    // After 14 days the password is needed again, and the Keychain copy is removed.
    s.backdate_password_unlock(15);
    assert_eq!(err(s.handle(Request::UnlockWithTouchId)), ErrorCode::Unavailable);
    assert!(f.device.keys.lock().unwrap().is_empty(), "lapsed device key is deleted");
    drop(s);

    // After a restart the password is needed once, then Touch ID works again.
    let mut s = f.service();
    match ok(s.handle(Request::Status)) {
        Reply::Status(st) => assert!(st.touch_id_enabled && !st.touch_id_ready),
        other => panic!("{other:?}"),
    }
    assert_eq!(err(s.handle(Request::UnlockWithTouchId)), ErrorCode::Unavailable);
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    ok(s.handle(Request::Lock));
    ok(s.handle(Request::UnlockWithTouchId));

    ok(s.handle(Request::TouchIdDisable));
    assert!(f.device.keys.lock().unwrap().is_empty());
}

fn browser(s: &mut Service, token: Option<&Secret>, request: BrowserRequest) -> Reply {
    s.handle(Request::Browser { client_id: "client-0123456789abcdef".into(), token: token.cloned(), request })
}

#[test]
fn browser_pairing_fill_and_save() {
    let f = fixture();
    let mut s = f.service();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    let gh = add_login(&mut s, "GitHub", "https://github.com", "vu", "gh-pw");

    match ok(browser(&mut s, None, BrowserRequest::Hello)) {
        Reply::Hello { paired, locked, .. } => assert!(!paired && !locked),
        other => panic!("{other:?}"),
    }
    assert_eq!(err(browser(&mut s, None, BrowserRequest::Matches { url: "https://github.com".into() })), ErrorCode::NotPaired);
    let code = match ok(browser(&mut s, None, BrowserRequest::Pair { name: "Chrome".into() })) {
        Reply::PairCode { code } => code,
        other => panic!("{other:?}"),
    };
    assert_eq!(code.len(), 6);
    match ok(browser(&mut s, None, BrowserRequest::PairStatus)) {
        Reply::PairStatus { status, token } => assert!(status == PairState::Pending && token.is_none()),
        other => panic!("{other:?}"),
    }
    assert_eq!(err(s.handle(Request::PairApprove { code: "000000x".into() })), ErrorCode::NotFound);
    match ok(s.handle(Request::Pairings)) {
        Reply::Pairings { pending, .. } => assert_eq!(pending[0].code, code),
        other => panic!("{other:?}"),
    }
    ok(s.handle(Request::PairApprove { code: code.clone() }));
    let token = match ok(browser(&mut s, None, BrowserRequest::PairStatus)) {
        Reply::PairStatus { status: PairState::Approved, token: Some(t) } => t,
        other => panic!("{other:?}"),
    };
    let wrong = Secret::new("0".repeat(64));
    assert_eq!(err(browser(&mut s, Some(&wrong), BrowserRequest::Matches { url: "https://github.com".into() })), ErrorCode::NotPaired);

    match ok(browser(&mut s, Some(&token), BrowserRequest::Matches { url: "https://github.com/login".into() })) {
        Reply::Matches { logins } => assert_eq!(logins[0].id, gh),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        err(browser(&mut s, Some(&token), BrowserRequest::Fill { id: gh.clone(), url: "https://github.com.evil.io".into() })),
        ErrorCode::Forbidden
    );
    match ok(browser(&mut s, Some(&token), BrowserRequest::Fill { id: gh.clone(), url: "https://github.com/login".into() })) {
        Reply::Fill { username, password, .. } => assert_eq!((username.as_deref(), password.as_str()), (Some("vu"), "gh-pw")),
        other => panic!("{other:?}"),
    }

    let save = |s: &mut Service, pw: &str| match ok(browser(s, Some(&token), BrowserRequest::Save {
        url: "https://news.example.com/signup?x=1".into(),
        username: Some("vu".into()),
        password: Secret::new(pw),
        title: None,
    })) {
        Reply::Saved { outcome, .. } => outcome,
        other => panic!("{other:?}"),
    };
    assert_eq!(save(&mut s, "first"), SaveOutcome::Added);
    assert_eq!(save(&mut s, "first"), SaveOutcome::Unchanged);
    assert_eq!(save(&mut s, "second"), SaveOutcome::Updated);
    match ok(s.handle(Request::Get { query: "news.example.com".into() })) {
        Reply::Entry { entry } => {
            assert_eq!(entry.summary.url.as_deref(), Some("https://news.example.com/"));
            assert_eq!(entry.secret.unwrap().as_str(), "second");
        }
        other => panic!("{other:?}"),
    }

    // Site rules: 163.com allows at most 16 characters.
    match ok(browser(&mut s, Some(&token), BrowserRequest::Generate { url: "https://mail.163.com/register".into() })) {
        Reply::Generated { password, .. } => assert!(password.len() <= 16 && password.len() >= 6),
        other => panic!("{other:?}"),
    }

    // The pairing survives a restart (it is stored in the vault), and can be removed.
    drop(s);
    let mut s = f.service();
    assert_eq!(err(browser(&mut s, Some(&token), BrowserRequest::Matches { url: "https://github.com".into() })), ErrorCode::Locked);
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    let id = match ok(s.handle(Request::Pairings)) {
        Reply::Pairings { paired, .. } => paired[0].id.clone(),
        other => panic!("{other:?}"),
    };
    ok(browser(&mut s, Some(&token), BrowserRequest::Matches { url: "https://github.com".into() }));
    ok(s.handle(Request::PairRemove { id }));
    assert_eq!(err(browser(&mut s, Some(&token), BrowserRequest::Matches { url: "https://github.com".into() })), ErrorCode::NotPaired);
}

#[test]
fn totp_attachments_import_and_audit() {
    let f = fixture();
    let mut s = f.service();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    assert_eq!(
        err(s.handle(Request::Add { entry: EntryInput { title: "x".into(), totp: Some(Secret::new("!!!")), ..Default::default() } })),
        ErrorCode::Invalid
    );
    ok(s.handle(Request::Add {
        entry: EntryInput { title: "Site".into(), secret: Some(Secret::new("pw")), totp: Some(Secret::new("JBSWY3DPEHPK3PXP")), ..Default::default() },
    }));
    match ok(s.handle(Request::Totp { query: "site".into() })) {
        Reply::Totp { code, remaining_seconds } => assert!(code.len() == 6 && (1..=30).contains(&remaining_seconds)),
        other => panic!("{other:?}"),
    }
    ok(s.handle(Request::AttachAdd { id: "site".into(), name: "codes.txt".into(), data_base64: "aGVsbG8=".into() }));
    match ok(s.handle(Request::AttachGet { id: "site".into(), attachment: "codes.txt".into() })) {
        Reply::Attachment { data_base64, .. } => assert_eq!(data_base64.as_str(), "aGVsbG8="),
        other => panic!("{other:?}"),
    }
    ok(s.handle(Request::AttachRemove { id: "site".into(), attachment: "codes.txt".into() }));

    let login = |t: &str, pw: &str| LoginInput {
        title: t.into(),
        url: Some(format!("https://{t}.example")),
        username: Some("vu".into()),
        password: Secret::new(pw),
        notes: None,
    };
    match ok(s.handle(Request::Import { logins: vec![login("a", "same-pw"), login("b", "same-pw")], policy: Policy::KeepBoth, dry_run: false })) {
        Reply::Imported { added, .. } => assert_eq!(added, 2),
        other => panic!("{other:?}"),
    }
    match ok(s.handle(Request::Audit)) {
        Reply::Audit(a) => assert_eq!(a.reused.len(), 1),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        err(s.handle(Request::ChangePassword { current_password: Secret::new("wrong"), new_password: Secret::new("new-master-password") })),
        ErrorCode::WrongPassword
    );
    ok(s.handle(Request::ChangePassword { current_password: Secret::new(MASTER), new_password: Secret::new("new-master-password") }));
}

#[test]
fn ssh_agent_lists_and_signs() {
    use signature::Verifier;
    use ssh_key::encoding::Decode;

    let f = fixture();
    let mut s = f.service();
    ok(s.handle(Request::Unlock { password: Secret::new(MASTER) }));
    let key: ssh_key::PrivateKey = ssh_key::private::Ed25519Keypair::from_seed(&[9u8; 32]).into();
    let pem = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
    assert_eq!(
        err(s.handle(Request::Add { entry: EntryInput { kind: Kind::Ssh, title: "bad".into(), secret: Some(Secret::new("junk")), ..Default::default() } })),
        ErrorCode::Invalid
    );
    ok(s.handle(Request::Add { entry: EntryInput { kind: Kind::Ssh, title: "laptop".into(), secret: Some(Secret::new(pem.as_str())), ..Default::default() } }));
    match ok(s.handle(Request::SshKeys)) {
        Reply::SshKeys { keys } => {
            assert!(keys[0].public_key.starts_with("ssh-ed25519 "));
            assert!(keys[0].fingerprint.starts_with("SHA256:"));
        }
        other => panic!("{other:?}"),
    }

    let service = std::sync::Arc::new(std::sync::Mutex::new(s));
    let ids = aikotoba_agent::ssh::answer(&service, &[11]);
    assert_eq!(ids[0], 12);
    assert_eq!(&ids[1..5], &1u32.to_be_bytes());
    let blob = key.public_key().to_bytes().unwrap();

    let mut req = vec![13];
    req.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    req.extend_from_slice(&blob);
    req.extend_from_slice(&5u32.to_be_bytes());
    req.extend_from_slice(b"hello");
    req.extend_from_slice(&0u32.to_be_bytes());
    let resp = aikotoba_agent::ssh::answer(&service, &req);
    assert_eq!(resp[0], 14);
    let mut dec = ssh_key::encoding::Decoder::new(&resp[5..]).unwrap();
    let sig = ssh_key::Signature::decode(&mut dec).unwrap();
    Verifier::verify(key.public_key(), b"hello", &sig).unwrap();

    // Locked: no keys offered, signing refused.
    service.lock().unwrap().lock();
    assert_eq!(aikotoba_agent::ssh::answer(&service, &[11]), vec![12, 0, 0, 0, 0]);
    assert_eq!(aikotoba_agent::ssh::answer(&service, &req), vec![5]);
}

#[test]
fn socket_server_end_to_end() {
    let f = fixture();
    let sock = f.path.with_file_name("agent.sock");
    let ssh_sock = f.path.with_file_name("ssh.sock");
    let agent = Agent::start(f.service(), &sock, Some(&ssh_sock)).unwrap();
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(Agent::start(f.service(), &sock, None).is_err(), "only one agent per socket");

    let mut c = Client::connect(&sock).unwrap();
    match c.call(&Request::Status).unwrap() {
        Reply::Status(st) => assert!(st.locked),
        other => panic!("{other:?}"),
    }
    ok(c.call(&Request::Unlock { password: Secret::new(MASTER) }).unwrap());
    let mut c2 = Client::connect(&sock).unwrap();
    match c2.call(&Request::List { query: String::new() }).unwrap() {
        Reply::Entries { entries } => assert!(entries.is_empty()),
        other => panic!("{other:?}"),
    }
    // Garbage gets an error, not a dropped connection.
    use std::io::{BufRead, BufReader, Write};
    let mut raw = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    raw.write_all(b"{\"op\":\"fly\"}\n").unwrap();
    let mut line = String::new();
    BufReader::new(raw).read_line(&mut line).unwrap();
    assert!(line.contains("\"invalid\""), "{line}");

    ok(c.call(&Request::Shutdown).unwrap());
    agent.wait();
    assert!(!sock.exists() && !ssh_sock.exists());
}
