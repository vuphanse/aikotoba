use std::fs;

use aikotoba_core::{EntryKind, EntryUpdate, Error, KdfParams, NewEntry, Vault};
use proptest::prelude::*;
use zeroize::Zeroizing;

/// Tiny Argon2id cost so tests run fast. Real vaults use KdfParams::DEFAULT.
const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};

fn z(s: &str) -> Option<Zeroizing<String>> {
    Some(Zeroizing::new(s.to_owned()))
}

fn login(title: &str, user: &str, pw: &str) -> NewEntry {
    NewEntry {
        kind: EntryKind::Login,
        title: title.into(),
        url: Some(format!("https://{}.example", title.to_lowercase())),
        username: Some(user.into()),
        secret: z(pw),
        notes: None,
        ..Default::default()
    }
}

#[test]
fn create_add_save_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, phrase) = Vault::create(&path, "correct horse battery", FAST).unwrap();
    assert_eq!(phrase.words().count(), 24);
    let id = v.add(login("GitHub", "vu", "gh-secret-1")).unwrap();
    v.add(NewEntry {
        kind: EntryKind::Token,
        title: "OpenAI key".into(),
        secret: z("sk-test-123"),
        notes: z("billing account"),
        ..Default::default()
    })
    .unwrap();
    v.save().unwrap();
    drop(v);

    let v = Vault::unlock(&path, "correct horse battery").unwrap();
    assert_eq!(v.entries().len(), 2);
    let gh = v.find("github").unwrap();
    assert_eq!(gh.id, id);
    assert_eq!(
        v.reveal_secret(gh).unwrap().unwrap().as_str(),
        "gh-secret-1"
    );
    let tok = v.find("openai").unwrap();
    assert_eq!(
        v.reveal_notes(tok).unwrap().unwrap().as_str(),
        "billing account"
    );
}

#[test]
fn secrets_are_not_stored_in_plain_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    v.add(login("Bank", "vu@example.com", "UNIQUE-PLAINTEXT-MARKER"))
        .unwrap();
    v.save().unwrap();
    let raw = fs::read(&path).unwrap();
    for needle in [&b"UNIQUE-PLAINTEXT-MARKER"[..], b"vu@example.com", b"Bank"] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle),
            "found {:?} in the file",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn wrong_password_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    drop(Vault::create(&path, "right password", FAST).unwrap());
    assert!(matches!(
        Vault::unlock(&path, "wrong password"),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn any_flipped_byte_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    v.add(login("Site", "me", "pw")).unwrap();
    v.save().unwrap();
    drop(v);
    let original = fs::read(&path).unwrap();
    for i in 0..original.len() {
        let mut bytes = original.clone();
        bytes[i] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        assert!(
            Vault::unlock(&path, "pw-pw-pw-pw-pw").is_err(),
            "flipping byte {i} of {} went unnoticed",
            original.len()
        );
    }
}

#[test]
fn truncated_or_extended_files_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    v.add(login("Site", "me", "pw")).unwrap();
    v.save().unwrap();
    drop(v);
    let original = fs::read(&path).unwrap();
    for cut in [1, 16, original.len() / 2] {
        fs::write(&path, &original[..original.len() - cut]).unwrap();
        assert!(Vault::unlock(&path, "pw-pw-pw-pw-pw").is_err(), "cut {cut}");
    }
    let mut longer = original.clone();
    longer.push(0);
    fs::write(&path, &longer).unwrap();
    assert!(Vault::unlock(&path, "pw-pw-pw-pw-pw").is_err());
}

#[test]
fn recovery_phrase_unlocks_and_resets_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, phrase) = Vault::create(&path, "forgotten one", FAST).unwrap();
    v.add(login("Mail", "vu", "mail-pw")).unwrap();
    v.save().unwrap();
    let words = phrase.as_str().to_uppercase(); // case and spacing should not matter
    drop(v);

    let mut v = Vault::unlock_with_recovery(&path, &format!("  {words}  ")).unwrap();
    v.change_password("brand new password", FAST).unwrap();
    drop(v);

    assert!(matches!(
        Vault::unlock(&path, "forgotten one"),
        Err(Error::WrongPassword)
    ));
    let v = Vault::unlock(&path, "brand new password").unwrap();
    assert_eq!(
        v.reveal_secret(v.find("mail").unwrap())
            .unwrap()
            .unwrap()
            .as_str(),
        "mail-pw"
    );
    drop(v);
    // The recovery phrase keeps working after a password change.
    Vault::unlock_with_recovery(&path, phrase.as_str()).unwrap();
}

#[test]
fn bad_recovery_phrases_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.aiko");
    let b = dir.path().join("b.aiko");
    drop(Vault::create(&a, "password a", FAST).unwrap());
    let (_, phrase_b) = Vault::create(&b, "password b", FAST).unwrap();
    assert!(matches!(
        Vault::unlock_with_recovery(&a, "not a real phrase"),
        Err(Error::InvalidRecoveryPhrase(_))
    ));
    assert!(matches!(
        Vault::unlock_with_recovery(&a, phrase_b.as_str()),
        Err(Error::WrongRecoveryPhrase)
    ));
}

#[test]
fn edit_and_remove() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    let id = v.add(login("Old name", "me", "old-pw")).unwrap();
    let other = v.add(login("Keep me", "you", "keep")).unwrap();
    v.update(
        &id,
        EntryUpdate {
            title: Some("New name".into()),
            username: Some(None),
            secret: Some(z("new-pw")),
            ..Default::default()
        },
    )
    .unwrap();
    v.save().unwrap();
    drop(v);

    let mut v = Vault::unlock(&path, "pw-pw-pw-pw-pw").unwrap();
    let e = v.find("new name").unwrap();
    assert_eq!(e.username, None);
    assert_eq!(v.reveal_secret(e).unwrap().unwrap().as_str(), "new-pw");
    v.remove(&id).unwrap();
    v.save().unwrap();
    drop(v);

    let v = Vault::unlock(&path, "pw-pw-pw-pw-pw").unwrap();
    assert_eq!(v.entries().len(), 1);
    assert_eq!(v.entries()[0].id, other);
}

#[test]
fn find_handles_ids_titles_and_ambiguity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    let a = v.add(login("Google", "work", "1")).unwrap();
    v.add(login("Google Ads", "work", "2")).unwrap();
    v.add(login("GitLab", "me", "3")).unwrap();
    assert_eq!(
        v.find("google").unwrap().id,
        a,
        "exact title wins over substring"
    );
    assert_eq!(v.find(&a[..6]).unwrap().id, a, "id prefix");
    assert!(matches!(v.find("g"), Err(Error::Ambiguous { .. })));
    assert!(matches!(v.find("nothing"), Err(Error::NoMatch(_))));
    assert_eq!(v.search("").len(), 3);
}

#[test]
fn only_one_process_can_open_a_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    assert!(matches!(
        Vault::unlock(&path, "pw-pw-pw-pw-pw"),
        Err(Error::InUse)
    ));
    drop(v);
    Vault::unlock(&path, "pw-pw-pw-pw-pw").unwrap();
}

#[test]
fn create_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    drop(Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap());
    assert!(matches!(
        Vault::create(&path, "other", FAST),
        Err(Error::AlreadyExists(_))
    ));
}

#[test]
fn saves_keep_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.aiko");
    let (mut v, _) = Vault::create(&path, "pw-pw-pw-pw-pw", FAST).unwrap();
    for i in 0..3 {
        v.add(login(&format!("Site {i}"), "me", "pw")).unwrap();
        v.save().unwrap();
    }
    drop(v);
    let backups = fs::read_dir(dir.path().join("backups")).unwrap().count();
    assert_eq!(backups, 3);
    // Every backup is itself an openable vault.
    for b in fs::read_dir(dir.path().join("backups")).unwrap() {
        Vault::unlock(&b.unwrap().path(), "pw-pw-pw-pw-pw").unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Whatever is stored comes back byte for byte after a save and reopen.
    #[test]
    fn round_trip_any_entries(
        entries in prop::collection::vec(
            ("\\PC{1,40}", proptest::option::of("\\PC{0,60}"), proptest::option::of("\\PC{0,30}"),
             "\\PC{0,80}", proptest::option::of("\\PC{0,200}")),
            0..12,
        ),
        password in "\\PC{1,40}",
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.aiko");
        let (mut v, _) = Vault::create(&path, &password, FAST).unwrap();
        let mut ids = Vec::new();
        for (title, url, user, secret, notes) in &entries {
            ids.push(v.add(NewEntry {
                kind: EntryKind::Login,
                title: title.clone(),
                url: url.clone(),
                username: user.clone(),
                secret: z(secret),
                notes: notes.as_deref().and_then(z),
                ..Default::default()
            }).unwrap());
        }
        v.save().unwrap();
        drop(v);

        let v = Vault::unlock(&path, &password).unwrap();
        prop_assert_eq!(v.entries().len(), entries.len());
        for (id, (title, url, user, secret, notes)) in ids.iter().zip(&entries) {
            let e = v.entries().iter().find(|e| &e.id == id).unwrap();
            prop_assert_eq!(&e.title, title);
            prop_assert_eq!(&e.url, url);
            prop_assert_eq!(&e.username, user);
            let got_secret = v.reveal_secret(e).unwrap().unwrap();
            prop_assert_eq!(got_secret.as_str(), secret.as_str());
            let got_notes = v.reveal_notes(e).unwrap();
            prop_assert_eq!(got_notes.as_ref().map(|s| s.as_str()), notes.as_deref());
        }
    }
}
