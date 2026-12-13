//! Import, autofill matching, TOTP, attachments and device (Touch ID) slots.

use aikotoba_core::import::parse_google_csv;
use aikotoba_core::{
    audit, ConflictPolicy, EntryKind, Error, KdfParams, Match, NewEntry, Vault,
};
use zeroize::Zeroizing;

const FAST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };

fn vault() -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let (v, _) = Vault::create(&dir.path().join("v.aiko"), "master-password-1", FAST).unwrap();
    (dir, v)
}

fn login(title: &str, url: &str, user: &str, pw: &str) -> NewEntry {
    NewEntry {
        kind: EntryKind::Login,
        title: title.into(),
        url: Some(url.into()),
        username: Some(user.into()),
        secret: Some(Zeroizing::new(pw.into())),
        ..Default::default()
    }
}

const CSV: &str = "name,url,username,password,note\n\
github.com,https://github.com/login,vu,gh-secret-1,\n\
mail,https://mail.example.com/,vu@example.com,mail-pw,work mail\n\
github.com,https://github.com/session,vu,gh-secret-1,\n\
empty,https://empty.example/,x,,\n";

#[test]
fn google_import_skips_duplicates_and_reports_conflicts() {
    let (_d, mut v) = vault();
    v.add(login("Mail", "https://mail.example.com", "VU@example.com", "older-pw")).unwrap();
    let (logins, empty) = parse_google_csv(CSV.as_bytes()).unwrap();
    assert_eq!((logins.len(), empty), (3, 1));

    let report = v.import(logins.clone(), ConflictPolicy::KeepBoth).unwrap();
    assert_eq!(report.added, 2, "{report:?}"); // github once, mail kept as a second entry
    assert_eq!(report.duplicates, 1);
    assert_eq!(report.conflicts.len(), 1);
    assert!(v.search("").iter().any(|e| e.title == "mail (imported)"));

    // Importing the same file again adds nothing.
    let again = v.import(logins.clone(), ConflictPolicy::KeepBoth).unwrap();
    assert_eq!(again.added, 0);
    assert_eq!(again.duplicates, 3);

    v.save().unwrap();
}

#[test]
fn import_policies_skip_and_replace() {
    let (_d, mut v) = vault();
    let id = v.add(login("Mail", "https://mail.example.com", "vu@example.com", "old")).unwrap();
    let (logins, _) = parse_google_csv(CSV.as_bytes()).unwrap();
    let skip = v.import(logins.clone(), ConflictPolicy::Skip).unwrap();
    assert_eq!((skip.added, skip.conflicts.len()), (1, 1));
    let replace = v.import(logins, ConflictPolicy::Replace).unwrap();
    assert_eq!(replace.replaced, 1);
    let e = v.entries().iter().find(|e| e.id == id).unwrap();
    assert_eq!(v.reveal_secret(e).unwrap().unwrap().as_str(), "mail-pw");
}

#[test]
fn autofill_matching_is_phishing_safe() {
    let (_d, mut v) = vault();
    v.add(login("GitHub", "https://github.com/login", "vu", "a")).unwrap();
    v.add(login("Gist", "https://gist.github.com", "vu", "b")).unwrap();
    v.add(login("Insecure", "http://old.example.com", "vu", "c")).unwrap();
    let titles = |url: &str| -> Vec<(String, Match)> {
        v.logins_for_url(url).into_iter().map(|(e, m)| (e.title.clone(), m)).collect()
    };
    let hits = titles("https://gist.github.com/new");
    assert_eq!(hits[0], ("Gist".into(), Match::SameHost));
    assert_eq!(hits[1], ("GitHub".into(), Match::SameSite));
    assert!(titles("https://github.com.evil.io/login").is_empty());
    assert!(titles("https://githhub.com/").is_empty());
    assert!(titles("http://github.com/").is_empty(), "https login on an http page");
    assert_eq!(titles("https://old.example.com").len(), 1, "http login may fill on https");
    assert!(titles("javascript:alert(1)").is_empty());
}

#[test]
fn totp_attachments_and_ssh_keys_survive_save() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.aiko");
    let (mut v, _) = Vault::create(&path, "master-password-1", FAST).unwrap();
    let id = v
        .add(NewEntry {
            totp: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".into())),
            ..login("Site", "https://site.example", "vu", "pw")
        })
        .unwrap();
    let ssh = v
        .add(NewEntry {
            kind: EntryKind::SshKey,
            title: "laptop key".into(),
            secret: Some(Zeroizing::new("-----BEGIN OPENSSH PRIVATE KEY-----".into())),
            public_key: Some("ssh-ed25519 AAAA test".into()),
            ..Default::default()
        })
        .unwrap();
    let att = v.add_attachment(&id, "/tmp/../backup-codes.txt", b"1111 2222").unwrap();
    assert!(v.add_attachment(&id, "big", &vec![0u8; (1 << 20) + 1]).is_err());
    v.save().unwrap();
    drop(v);

    let v = Vault::unlock(&path, "master-password-1").unwrap();
    let e = v.entries().iter().find(|e| e.id == id).unwrap();
    assert_eq!(v.reveal_totp(e).unwrap().unwrap().as_str(), "JBSWY3DPEHPK3PXP");
    let a = v.find_attachment(e, "backup-codes.txt").unwrap();
    assert_eq!(a.id, att);
    assert_eq!(v.read_attachment(e, a).unwrap().as_slice(), b"1111 2222");
    let k = v.entries().iter().find(|e| e.id == ssh).unwrap();
    assert_eq!(k.kind, EntryKind::SshKey);
    assert_eq!(k.public_key.as_deref(), Some("ssh-ed25519 AAAA test"));
    // Old vault files without the new fields still open (serde defaults); the file
    // never stores the TOTP secret in the clear.
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(16).any(|w| w == b"JBSWY3DPEHPK3PXP"));
}

#[test]
fn device_slot_unlocks_and_can_be_removed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v.aiko");
    let (mut v, _) = Vault::create(&path, "master-password-1", FAST).unwrap();
    let key = [7u8; 32];
    let id = v.add_device_slot(&key).unwrap();
    assert_eq!(v.device_slot_ids(), vec![id.clone()]);
    drop(v);
    assert_eq!(Vault::device_slots_in(&path).unwrap(), vec![id.clone()]);
    assert!(matches!(
        Vault::unlock_with_device_key(&path, &id, &[8u8; 32]),
        Err(Error::WrongPassword)
    ));
    let mut v = Vault::unlock_with_device_key(&path, &id, &key).unwrap();
    // Changing the master password keeps the device slot.
    v.change_password("master-password-2", FAST).unwrap();
    assert_eq!(v.device_slot_ids().len(), 1);
    assert_eq!(v.remove_device_slots(None).unwrap(), 1);
    drop(v);
    assert!(Vault::unlock_with_device_key(&path, &id, &key).is_err());
    Vault::unlock(&path, "master-password-2").unwrap();
}

#[test]
fn audit_finds_reuse_weak_and_duplicates() {
    let (_d, mut v) = vault();
    v.add(login("A", "https://a.example", "vu", "password1")).unwrap();
    v.add(login("B", "https://b.example", "vu", "password1")).unwrap();
    v.add(login("C", "https://c.example", "vu", "Xk9#mQ2!vL7@pR4z")).unwrap();
    v.add(login("C again", "https://www.c.example", "VU", "Zr8$wN3^tH6&jB1q")).unwrap();
    let r = audit::audit(&v).unwrap();
    assert_eq!(r.checked, 4);
    assert_eq!(r.reused.len(), 1);
    assert_eq!(r.reused[0].len(), 2);
    assert_eq!(r.weak.len(), 2);
    assert_eq!(r.duplicates.len(), 1);
}
