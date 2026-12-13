//! End-to-end tests for milestone 2 and later commands: Google import, audit, generator
//! modes, `run`, TOTP, attachments, SSH keys, settings and the background agent.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

fn new_vault() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("test.aiko");
    aiko(&path)
        .args(["init", "--kdf-memory-mib", "19", "--kdf-iterations", "2", "--kdf-parallelism", "1"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success();
    (dir, path)
}

fn stdout_of(vault: &Path, args: &[&str], stdin: String) -> String {
    let out = aiko(vault).args(args).write_stdin(stdin).assert().success().get_output().stdout.clone();
    String::from_utf8(out).unwrap()
}

const CSV: &str = "name,url,username,password,note\n\
github.com,https://github.com/login,vu,gh-pass-1234567,\n\
example.org,https://example.org/,vu@example.org,shared-password,my note\n\
shop.example,https://shop.example/account,vu,shared-password,\n\
github.com,https://github.com/login,vu,gh-pass-1234567,\n\
empty.example,https://empty.example/,vu,,\n";

#[test]
fn google_import_dry_run_then_real_then_audit() {
    let (dir, vault) = new_vault();
    let csv = dir.path().join("Google Passwords.csv");
    fs::write(&csv, CSV).unwrap();

    aiko(&vault)
        .args(["import", "google"])
        .arg(&csv)
        .arg("--dry-run")
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("Read 4 logins"))
        .stderr(predicate::str::contains("1 rows without a password skipped"))
        .stderr(predicate::str::contains("3 would be added, 1 already in the vault"))
        .stderr(predicate::str::contains("Nothing was changed"));
    aiko(&vault).arg("list").write_stdin(format!("{MASTER}\n")).assert().success().stderr("No entries.\n");

    aiko(&vault)
        .args(["import", "google"])
        .arg(&csv)
        .arg("--delete-file")
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("3 added, 1 already in the vault"));
    assert!(!csv.exists(), "the CSV should be deleted");

    let list = stdout_of(&vault, &["list"], format!("{MASTER}\n"));
    assert!(list.contains("github.com") && list.contains("example.org") && list.contains("shop.example"));
    assert_eq!(stdout_of(&vault, &["get", "github"], format!("{MASTER}\n")), "gh-pass-1234567\n");
    assert_eq!(stdout_of(&vault, &["get", "example.org", "-f", "notes"], format!("{MASTER}\n")), "my note\n");

    // Importing again finds only duplicates.
    fs::write(&csv, CSV).unwrap();
    aiko(&vault)
        .args(["import", "google"])
        .arg(&csv)
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("0 added, 4 already in the vault"));

    // A changed password with --on-conflict skip leaves the vault alone.
    fs::write(&csv, "name,url,username,password\ngithub.com,https://github.com/,vu,new-password-999\n").unwrap();
    aiko(&vault)
        .args(["import", "google", "--on-conflict", "skip"])
        .arg(&csv)
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("1 with a different password"));
    assert_eq!(stdout_of(&vault, &["get", "github"], format!("{MASTER}\n")), "gh-pass-1234567\n");
    // ... and replace updates it.
    aiko(&vault)
        .args(["import", "google", "--on-conflict", "replace"])
        .arg(&csv)
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("1 updated"));
    assert_eq!(stdout_of(&vault, &["get", "github"], format!("{MASTER}\n")), "new-password-999\n");

    let audit = stdout_of(&vault, &["audit"], format!("{MASTER}\n"));
    assert!(audit.contains("The same password is used by"), "{audit}");
    assert!(audit.contains("example.org") && audit.contains("shop.example"), "{audit}");
}

#[test]
fn generator_modes() {
    let (_d, vault) = new_vault();
    let pp = stdout_of(&vault, &["gen", "--passphrase", "--words", "5", "--separator", "."], String::new());
    assert_eq!(pp.trim().split('.').count(), 5, "{pp}");
    let pin = stdout_of(&vault, &["gen", "--pin", "6"], String::new());
    assert!(pin.trim().len() == 6 && pin.trim().chars().all(|c| c.is_ascii_digit()), "{pin}");
    let ruled = stdout_of(&vault, &["gen", "--rules", "minlength: 10; maxlength: 10; allowed: lower; required: digit"], String::new());
    let r = ruled.trim();
    assert_eq!(r.len(), 10, "{r}");
    assert!(r.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) && r.chars().any(|c| c.is_ascii_digit()), "{r}");
    // A site with known rules (6 digits only).
    let site = stdout_of(&vault, &["gen", "--site", "amundi-ee.com"], String::new());
    assert!(site.trim().len() == 6 && site.trim().chars().all(|c| c.is_ascii_digit()), "{site}");

    // `add -g` with a URL follows that site's rules.
    let printed = stdout_of(
        &vault,
        &["add", "Amundi", "--url", "https://amundi-ee.com/login", "-u", "vu", "-g"],
        format!("{MASTER}\n"),
    );
    let stored = stdout_of(&vault, &["get", "amundi"], format!("{MASTER}\n"));
    assert_eq!(printed, stored);
    assert!(stored.trim().len() == 6 && stored.trim().chars().all(|c| c.is_ascii_digit()), "{stored}");
}

#[test]
fn run_passes_secrets_in_env() {
    let (_d, vault) = new_vault();
    aiko(&vault)
        .args(["add", "OpenAI key", "-k", "token", "-u", "svc"])
        .write_stdin(format!("{MASTER}\nsk-test-123\n"))
        .assert()
        .success();
    aiko(&vault)
        .args(["run", "-e", "API_KEY=openai", "-e", "API_USER=openai:username", "--", "sh", "-c", "printf '%s/%s' \"$API_KEY\" \"$API_USER\""])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stdout("sk-test-123/svc");
    aiko(&vault)
        .args(["run", "-e", "1BAD=openai", "--", "true"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a valid environment variable"));
}

#[test]
fn totp_and_attachments() {
    let (dir, vault) = new_vault();
    aiko(&vault)
        .args(["add", "AWS", "-u", "root", "--totp"])
        .write_stdin(format!("{MASTER}\naws-password-123\nJBSWY3DPEHPK3PXP\n"))
        .assert()
        .success();
    let code = stdout_of(&vault, &["totp", "aws"], format!("{MASTER}\n"));
    assert!(code.trim().len() == 6 && code.trim().chars().all(|c| c.is_ascii_digit()), "{code}");
    assert!(stdout_of(&vault, &["list"], format!("{MASTER}\n")).contains("[2fa]"));

    let file = dir.path().join("recovery-codes.txt");
    fs::write(&file, "1111-2222\n3333-4444\n").unwrap();
    aiko(&vault).args(["attach", "add", "aws"]).arg(&file).write_stdin(format!("{MASTER}\n")).assert().success();
    assert!(stdout_of(&vault, &["get", "aws", "-f", "all"], format!("{MASTER}\n")).contains("attached: recovery-codes.txt (20 bytes)"));
    let out = stdout_of(&vault, &["attach", "get", "aws", "recovery-codes.txt", "-o", "-"], format!("{MASTER}\n"));
    assert_eq!(out, "1111-2222\n3333-4444\n");
    aiko(&vault).args(["attach", "rm", "aws", "recovery-codes.txt"]).write_stdin(format!("{MASTER}\n")).assert().success();
    assert!(!stdout_of(&vault, &["list"], format!("{MASTER}\n")).contains("file(s)"));
}

#[test]
fn ssh_keys_are_stored() {
    use ssh_key::private::{Ed25519Keypair, KeypairData};
    let (dir, vault) = new_vault();
    let key = ssh_key::PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&[9u8; 32])), "test").unwrap();
    let file = dir.path().join("id_ed25519");
    fs::write(&file, key.to_openssh(ssh_key::LineEnding::LF).unwrap().as_bytes()).unwrap();
    let public = key.public_key().to_openssh().unwrap();

    let out = stdout_of(&vault, &["ssh", "add", "laptop", file.to_str().unwrap()], format!("{MASTER}\n"));
    assert!(out.starts_with(public.split_whitespace().take(2).collect::<Vec<_>>().join(" ").as_str()), "{out}");
    let list = stdout_of(&vault, &["ssh", "list"], format!("{MASTER}\n"));
    assert!(list.contains("SHA256:") && list.contains("laptop"), "{list}");
    let env = stdout_of(&vault, &["ssh", "env"], String::new());
    assert!(env.starts_with("export SSH_AUTH_SOCK=") && env.contains("ssh-agent.sock"), "{env}");
}

#[test]
fn settings_are_saved() {
    let (_d, vault) = new_vault();
    let s = stdout_of(&vault, &["settings", "--auto-lock", "5", "--clipboard", "15", "--lock-on-sleep", "off"], String::new());
    assert!(s.contains("5 min") && s.contains("15 s") && s.contains("lock on sleep:    off"), "{s}");
    let s = stdout_of(&vault, &["settings"], String::new());
    assert!(s.contains("5 min") && s.contains("15 s"), "{s}");
}

#[test]
fn init_calibrate_picks_settings() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("c.aiko");
    aiko(&path)
        .args(["init", "--calibrate", "100"])
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("Argon2id:").and(predicate::str::contains("MiB")));
    assert_eq!(stdout_of(&path, &["list"], format!("{MASTER}\n")), "");
}

/// Stops the agent if a test fails midway.
struct AgentGuard(PathBuf);
impl Drop for AgentGuard {
    fn drop(&mut self) {
        let _ = aiko(&self.0).args(["agent", "stop"]).ok();
    }
}

#[test]
fn background_agent_unlock_use_lock_stop() {
    let (dir, vault) = new_vault();
    let _guard = AgentGuard(vault.clone());
    aiko(&vault)
        .args(["add", "GitHub", "-u", "vu"])
        .write_stdin(format!("{MASTER}\ngh-secret-pass\n"))
        .assert()
        .success();
    aiko(&vault).arg("status").assert().success().stdout(predicate::str::contains("not running"));

    // Unlock starts the agent; afterwards commands need no password.
    aiko(&vault)
        .arg("unlock")
        .write_stdin(format!("{MASTER}\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("Unlocked (1 entries)"));
    let socket = dir.path().join("agent.sock");
    assert!(socket.exists());
    assert_eq!(stdout_of(&vault, &["get", "github"], String::new()), "gh-secret-pass\n");
    aiko(&vault)
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("unlocked, 1 entries").and(predicate::str::contains("ssh-agent.sock")));
    aiko(&vault).args(["copy", "github"]).assert().success().stderr(predicate::str::contains("clears in 30 seconds"));
    aiko(&vault)
        .args(["add", "Token", "-k", "token"])
        .write_stdin("tok-123\n")
        .assert()
        .success();
    aiko(&vault).args(["settings", "--auto-lock", "3"]).assert().success();
    aiko(&vault).arg("status").assert().success().stdout(predicate::str::contains("locks in: 3:00").or(predicate::str::contains("locks in: 2:5")));

    // A second process can't open the vault file while the agent holds it, but goes through the agent.
    aiko(&vault).arg("lock").assert().success().stderr("Locked.\n");
    aiko(&vault).args(["get", "github"]).write_stdin("").assert().failure().stderr(predicate::str::contains("Master password"));
    aiko(&vault)
        .args(["get", "token"])
        .write_stdin("wrong password here\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("wrong master password"));
    aiko(&vault).args(["get", "token"]).write_stdin(format!("{MASTER}\n")).assert().success().stdout("tok-123\n");

    // Touch ID isn't available here.
    aiko(&vault).args(["touch-id", "on"]).assert().failure();
    // No browsers yet.
    aiko(&vault).args(["browser", "list"]).assert().success().stdout(predicate::str::contains("No browsers"));

    aiko(&vault).args(["agent", "stop"]).assert().success();
    let start = Instant::now();
    while socket.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!socket.exists(), "the socket should be removed");
    // Without the agent, commands open the file directly again.
    assert_eq!(stdout_of(&vault, &["get", "token"], format!("{MASTER}\n")), "tok-123\n");
}

#[test]
fn install_host_writes_manifest() {
    let home = TempDir::new().unwrap();
    let chrome = if cfg!(target_os = "macos") {
        home.path().join("Library/Application Support/Google/Chrome")
    } else {
        home.path().join(".config/google-chrome")
    };
    fs::create_dir_all(&chrome).unwrap();
    let host = home.path().join("aikotoba-host");
    fs::write(&host, "#!/bin/sh\n").unwrap();
    let (_d, vault) = new_vault();
    aiko(&vault)
        .env("HOME", home.path())
        .args(["browser", "install-host", "--host"])
        .arg(&host)
        .assert()
        .success();
    let manifest = fs::read_to_string(chrome.join("NativeMessagingHosts/com.aikotoba.host.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(v["name"], "com.aikotoba.host");
    assert_eq!(v["type"], "stdio");
    let origin = v["allowed_origins"][0].as_str().unwrap();
    assert!(origin.starts_with("chrome-extension://") && origin.ends_with('/'), "{origin}");
    aiko(&vault).args(["browser", "install-host", "--extension-id", "nope"]).assert().failure();
}

#[test]
fn export_kdbx_opens_in_keepass() {
    let (dir, vault) = new_vault();
    aiko(&vault)
        .args(["add", "GitHub", "--url", "https://github.com", "-u", "vu"])
        .write_stdin(format!("{MASTER}\ngh-password-123\n"))
        .assert()
        .success();
    let out = dir.path().join("backup.kdbx");
    aiko(&vault)
        .args(["export", "kdbx"])
        .arg(&out)
        .write_stdin(format!("{MASTER}\nkeepass-export-pw\n"))
        .assert()
        .success()
        .stderr(predicate::str::contains("Wrote 1 entries"));
    let bytes = fs::read(&out).unwrap();
    let db = keepass::Database::parse(&bytes, keepass::DatabaseKey::new().with_password("keepass-export-pw")).unwrap();
    let root = db.root();
    let logins = root.group_by_name("Logins").unwrap();
    let e = logins.entry_by_name("GitHub").unwrap();
    assert_eq!(e.get_password(), Some("gh-password-123"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // It never overwrites a file, and a wrong master password writes nothing.
    aiko(&vault).args(["export", "kdbx"]).arg(&out).write_stdin(format!("{MASTER}\nkeepass-export-pw\n")).assert().failure();
    let other = dir.path().join("other.kdbx");
    aiko(&vault).args(["export", "kdbx"]).arg(&other).write_stdin("wrong master pw\nkeepass-export-pw\n").assert().failure();
    assert!(!other.exists());
}
