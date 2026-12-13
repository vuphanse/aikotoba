//! KeePass export: write a KDBX 4 file and read it back with the keepass crate.

use aikotoba_core::export::export_kdbx;
use aikotoba_core::{EntryKind, KdfParams, NewEntry, Vault};
use keepass::{Database, DatabaseKey};
use zeroize::Zeroizing;

const FAST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };

fn z(s: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(s.into()))
}

#[test]
fn exported_file_opens_in_keepass_with_every_field() {
    let dir = tempfile::tempdir().unwrap();
    let (mut v, _) = Vault::create(&dir.path().join("v.aiko"), "master-password-1", FAST).unwrap();
    let gh = v
        .add(NewEntry {
            kind: EntryKind::Login,
            title: "GitHub".into(),
            url: Some("https://github.com".into()),
            username: Some("vu".into()),
            secret: z("gh-pass"),
            notes: z("work account"),
            totp: z("JBSWY3DPEHPK3PXP"),
            ..Default::default()
        })
        .unwrap();
    v.add_attachment(&gh, "codes.txt", b"recovery codes").unwrap();
    v.add(NewEntry { kind: EntryKind::Token, title: "npm".into(), secret: z("npm_tok"), ..Default::default() }).unwrap();
    v.add(NewEntry {
        kind: EntryKind::SshKey,
        title: "laptop key".into(),
        secret: z("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"),
        public_key: Some("ssh-ed25519 AAAA laptop".into()),
        ..Default::default()
    })
    .unwrap();

    let mut file = Vec::new();
    let report = export_kdbx(&v, &mut file, "export-pw", FAST).unwrap();
    assert_eq!((report.entries, report.attachments), (3, 2));

    assert!(Database::parse(&file, DatabaseKey::new().with_password("wrong")).is_err());
    let db = Database::parse(&file, DatabaseKey::new().with_password("export-pw")).unwrap();
    let root = db.root();
    let logins = root.group_by_name("Logins").unwrap();
    let e = logins.entry_by_name("GitHub").unwrap();
    assert_eq!(e.get_username(), Some("vu"));
    assert_eq!(e.get_password(), Some("gh-pass"));
    assert_eq!(e.get_url(), Some("https://github.com"));
    assert_eq!(e.get("Notes"), Some("work account"));
    assert!(e.get("otp").unwrap().starts_with("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP"));
    let (name, att) = e.attachments_named().next().unwrap();
    assert_eq!(name, "codes.txt");
    assert_eq!(att.data.get().as_slice(), b"recovery codes");

    let tokens = root.group_by_name("Tokens").unwrap();
    let tok = tokens.entry_by_name("npm").unwrap();
    assert_eq!(tok.get_password(), Some("npm_tok"));

    let ssh = root.group_by_name("SSH keys").unwrap();
    let key = ssh.entry_by_name("laptop key").unwrap();
    assert_eq!(key.get("PublicKey"), Some("ssh-ed25519 AAAA laptop"));
    let (kname, kdata) = key.attachments_named().next().unwrap();
    assert_eq!(kname, "laptop_key.key");
    assert!(kdata.data.get().starts_with(b"-----BEGIN OPENSSH"));
    assert!(root.group_by_name("Notes").is_none());
}

#[test]
fn export_needs_a_password() {
    let dir = tempfile::tempdir().unwrap();
    let (v, _) = Vault::create(&dir.path().join("v.aiko"), "master-password-1", FAST).unwrap();
    assert!(export_kdbx(&v, &mut Vec::new(), "", FAST).is_err());
}
