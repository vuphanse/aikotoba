//! End-to-end tests for the `aiko` binary. Prompts read from piped stdin.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

const MASTER: &str = "correct horse battery staple";

fn aiko(vault: &Path) -> Command {
    let mut cmd = Command::cargo_bin("aiko").unwrap();
    cmd.arg("--vault")
        .arg(vault)
        .env_remove("AIKOTOBA_VAULT")
        .env_remove("AIKOTOBA_SOCKET")
        .env("AIKOTOBA_CLIPBOARD", "memory");
    cmd
}

/// A vault created with the smallest Argon2id settings the CLI allows, to keep tests quick.
fn new_vault() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("test.aiko");
    aiko(&path)
        .args([
            "init",
            "--kdf-memory-mib",
            "19",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("recovery phrase"))
        .stderr(predicate::str::contains("24."));
    (dir, path)
}

#[test]
fn add_then_get_and_list() {
    let (_dir, vault) = new_vault();
    aiko(&vault)
        .args(["add", "GitHub", "--url", "https://github.com", "-u", "vu"])
        .write_stdin(format!("{MASTER}\nhunter2-but-longer\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["get", "github"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout("hunter2-but-longer\n");
    aiko(&vault)
        .args(["get", "git", "--field", "username"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout("vu\n");
    aiko(&vault)
        .args(["list"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("GitHub").and(predicate::str::contains("https://github.com")),
        )
        .stdout(predicate::str::contains("hunter2").not());
}

#[test]
fn generated_password_is_stored() {
    let (_dir, vault) = new_vault();
    let out = aiko(&vault)
        .args(["add", "Bank", "--generate", "--length", "32"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let generated = String::from_utf8(out).unwrap();
    assert_eq!(generated.trim_end().chars().count(), 32);
    aiko(&vault)
        .args(["get", "Bank"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout(generated);
}

#[test]
fn tokens_and_notes() {
    let (_dir, vault) = new_vault();
    aiko(&vault)
        .args(["add", "OpenAI key", "--kind", "token", "--notes"])
        .write_stdin(format!("{MASTER}\nsk-test-123\nrotate yearly\nowner: me\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["get", "openai", "--field", "notes"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout("rotate yearly\nowner: me\n");
    aiko(&vault)
        .args(["add", "Wifi", "--kind", "note"])
        .write_stdin(format!("{MASTER}\nSSID home, pass on the router\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["get", "wifi", "--field", "all"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("kind:     note"));
}

#[test]
fn wrong_master_password_fails() {
    let (_dir, vault) = new_vault();
    aiko(&vault)
        .args(["list"])
        .write_stdin("not the password\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("aiko:"));
}

#[test]
fn edit_and_remove() {
    let (_dir, vault) = new_vault();
    aiko(&vault)
        .args(["add", "Mail", "-u", "old@example.com"])
        .write_stdin(format!("{MASTER}\nfirst-password\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["edit", "mail", "-u", "new@example.com", "--password"])
        .write_stdin(format!("{MASTER}\nsecond-password\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["get", "mail", "--field", "all"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("new@example.com")
                .and(predicate::str::contains("second-password")),
        );
    // Without a terminal, deleting needs --yes.
    aiko(&vault)
        .args(["rm", "mail"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("--yes"));
    aiko(&vault)
        .args(["rm", "mail", "--yes"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["get", "mail"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure();
}

#[test]
fn change_master_password() {
    let (_dir, vault) = new_vault();
    aiko(&vault)
        .args(["passwd"])
        .write_stdin(format!("{MASTER}\na brand new master pw\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["list"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure();
    aiko(&vault)
        .args(["list"])
        .write_stdin("a brand new master pw\n")
        .assert()
        .success();
}

#[test]
fn recover_with_phrase() {
    let dir = TempDir::new().unwrap();
    let vault = dir.path().join("r.aiko");
    let out = aiko(&vault)
        .args([
            "init",
            "--kdf-memory-mib",
            "19",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .get_output()
        .stderr
        .clone();
    let text = String::from_utf8(out).unwrap();
    // Pull the 24 words out of lines like " 1. abandon   2. ability ..."
    let words: Vec<&str> = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0].ends_with('.') && w[0].trim_end_matches('.').parse::<u32>().is_ok())
        .map(|w| w[1])
        .collect();
    assert_eq!(words.len(), 24, "could not read the phrase from: {text}");
    aiko(&vault)
        .args(["recover"])
        .write_stdin(format!("{}\nmy new master password\n", words.join(" ")))
        .assert()
        .success();
    aiko(&vault)
        .args(["list"])
        .write_stdin("my new master password\n")
        .assert()
        .success();
}

#[test]
fn init_rules() {
    let (_dir, vault) = new_vault();
    // Refuses to overwrite.
    aiko(&vault)
        .args([
            "init",
            "--kdf-memory-mib",
            "19",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
    let dir = TempDir::new().unwrap();
    let other = dir.path().join("o.aiko");
    // Short master password.
    aiko(&other)
        .args([
            "init",
            "--kdf-memory-mib",
            "19",
            "--kdf-iterations",
            "2",
            "--kdf-parallelism",
            "1",
        ])
        .write_stdin("short\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("at least 12"));
    // Weak Argon2id settings.
    aiko(&other)
        .args(["init", "--kdf-memory-mib", "8"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("OWASP"));
    assert!(!other.exists());
}

#[test]
fn missing_vault_points_to_init() {
    let dir = TempDir::new().unwrap();
    aiko(&dir.path().join("none.aiko"))
        .args(["list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("aiko init"));
}

#[test]
fn gen_needs_no_vault() {
    let out = Command::cargo_bin("aiko")
        .unwrap()
        .args(["gen", "--length", "40", "--no-symbols"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let pw = String::from_utf8(out).unwrap();
    let pw = pw.trim_end();
    assert_eq!(pw.chars().count(), 40);
    assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
    Command::cargo_bin("aiko")
        .unwrap()
        .args(["gen", "--length", "4"])
        .assert()
        .failure();
}
