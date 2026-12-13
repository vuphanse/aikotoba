//! `aiko`, the aikotoba command-line vault.
//!
//! When the aikotoba agent (or the menu-bar app) is running, commands go through it and
//! need no master password while it is unlocked. Otherwise each command opens the vault
//! file itself and asks for the master password.

use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use aikotoba_agent::clipboard::{self, Clipboard, MemoryClipboard};
use aikotoba_agent::protocol::*;
use aikotoba_agent::{device, paths, Agent, Client, Service, ServiceOptions};
use aikotoba_core::import::parse_google_csv;
use aikotoba_core::{KdfParams, Vault};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use clap::{Args, Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

/// Shortest master password `aiko init` accepts.
const MIN_MASTER_LEN: usize = 12;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Chrome extension id fixed by the key in `extension/manifest.json`.
const EXTENSION_ID: &str = include_str!("../../../extension/EXTENSION_ID").trim_ascii();
const HOST_NAME: &str = "com.aikotoba.host";

#[derive(Parser)]
#[command(
    name = "aiko",
    version,
    about = "aikotoba: a local, encrypted password vault",
    long_about = "aikotoba keeps passwords, API tokens, SSH keys and notes in one encrypted file on \
                  this computer. Nothing is sent over the network.\n\nWith the agent running \
                  (`aiko unlock`, or the menu-bar app), commands need no master password until it \
                  locks again. Passwords are read from the terminal without echo; when stdin is \
                  not a terminal, each prompt reads one line from stdin instead."
)]
struct Cli {
    /// Vault file to use [default: the aikotoba folder in your user data directory]
    #[arg(long, global = true, env = "AIKOTOBA_VAULT", value_name = "PATH")]
    vault: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault and show its recovery phrase
    Init(InitArgs),
    /// Unlock the vault in the background agent (starting it if needed)
    Unlock {
        /// Don't try Touch ID; always ask for the master password
        #[arg(long)]
        password: bool,
    },
    /// Lock the agent now
    Lock,
    /// Show whether the agent is running and unlocked
    Status,
    /// Run the agent in the foreground, or start or stop it in the background
    Agent {
        #[command(subcommand)]
        action: Option<AgentAction>,
    },
    /// Add a login, token or note
    Add(AddArgs),
    /// Print an entry's password (or another field) to stdout
    Get(GetArgs),
    /// Copy a password, username or TOTP code to the clipboard (cleared after 30 s)
    Copy(CopyArgs),
    /// Print the current TOTP code of an entry
    Totp {
        /// Entry title, search term or id
        query: String,
    },
    /// List entries, optionally filtered by a search term
    #[command(alias = "ls")]
    List {
        /// Text to look for in titles, URLs and usernames
        query: Option<String>,
    },
    /// Change an entry
    Edit(EditArgs),
    /// Delete an entry
    #[command(alias = "remove")]
    Rm {
        /// Entry title, search term or id
        query: String,
        /// Delete without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// Generate a password or passphrase (no vault needed)
    Gen(GenArgs),
    /// Import logins from another password manager
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// Export everything to another password manager's format
    Export {
        #[command(subcommand)]
        format: ExportFormat,
    },
    /// Find reused, weak and duplicate passwords
    Audit,
    /// Run a command with secrets from the vault in environment variables
    Run(RunArgs),
    /// Store small files (recovery codes, licence keys) with an entry
    Attach {
        #[command(subcommand)]
        action: AttachAction,
    },
    /// SSH keys and the built-in SSH agent
    Ssh {
        #[command(subcommand)]
        action: SshAction,
    },
    /// Turn Touch ID unlock on or off
    TouchId {
        #[arg(value_enum)]
        state: OnOff,
    },
    /// Pair browsers for autofill and install the Chrome native host
    Browser {
        #[command(subcommand)]
        action: BrowserAction,
    },
    /// Show or change settings (auto-lock, clipboard, shortcut)
    Settings(SettingsArgs),
    /// Change the master password
    Passwd,
    /// Unlock with the 24-word recovery phrase and set a new master password
    Recover,
    /// Show where the vault file is
    Where,
}

#[derive(Subcommand)]
enum AgentAction {
    /// Start the agent in the background
    Start,
    /// Stop the agent (locks the vault)
    Stop,
}

#[derive(Subcommand)]
enum ImportSource {
    /// A CSV exported from Google Password Manager (passwords.google.com, Settings, Export)
    Google(ImportGoogleArgs),
}

#[derive(Args)]
struct ImportGoogleArgs {
    /// The exported CSV file
    file: PathBuf,
    /// Show what would happen without changing the vault
    #[arg(long)]
    dry_run: bool,
    /// When a site and username already exist with a different password
    #[arg(long, value_enum, default_value_t = OnConflict::KeepBoth)]
    on_conflict: OnConflict,
    /// Delete the CSV after a successful import (it holds every password in plain text)
    #[arg(long, conflicts_with = "dry_run")]
    delete_file: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum OnConflict {
    /// Keep the existing entry and add the imported one as "(imported)"
    KeepBoth,
    /// Keep the existing entry, skip the imported one
    Skip,
    /// Replace the existing password with the imported one
    Replace,
}

#[derive(Subcommand)]
enum AttachAction {
    /// Attach a file (up to 1 MiB) to an entry
    Add { query: String, file: PathBuf },
    /// Write an attachment to a file, or to stdout with `-o -`
    Get {
        query: String,
        name: String,
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Remove an attachment
    Rm { query: String, name: String },
}

#[derive(Subcommand)]
enum SshAction {
    /// Store an OpenSSH private key (Ed25519 or ECDSA) in the vault
    Add {
        /// A name for the key, such as "laptop"
        title: String,
        /// The private key file, such as ~/.ssh/id_ed25519
        file: PathBuf,
    },
    /// List the SSH keys in the vault
    List,
    /// Print the shell line that points ssh at the aikotoba SSH agent
    Env,
}

#[derive(Subcommand)]
enum BrowserAction {
    /// Show browsers waiting for approval and paired browsers
    List,
    /// Approve a browser showing this code
    Approve { code: String },
    /// Refuse a browser showing this code
    Deny { code: String },
    /// Unpair a browser
    Remove { id: String },
    /// Register the native messaging host with Google Chrome (run once)
    InstallHost {
        /// Path of the aikotoba-host binary [default: next to aiko]
        #[arg(long)]
        host: Option<PathBuf>,
        /// Extension id, if you loaded the extension with a different key
        #[arg(long, default_value = EXTENSION_ID)]
        extension_id: String,
    },
}

#[derive(Args)]
struct SettingsArgs {
    /// Minutes without use before the agent locks (0: never)
    #[arg(long, value_name = "MIN")]
    auto_lock: Option<u32>,
    /// Seconds before a copied secret is cleared (0: never)
    #[arg(long, value_name = "SEC")]
    clipboard: Option<u32>,
    /// Global shortcut for quick search in the menu-bar app
    #[arg(long)]
    hotkey: Option<String>,
    /// Lock when the Mac sleeps or the screen locks
    #[arg(long, value_enum)]
    lock_on_sleep: Option<OnOff>,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OnOff {
    On,
    Off,
}

#[derive(Args)]
struct InitArgs {
    /// Argon2id memory in MiB (minimum 19)
    #[arg(long, default_value_t = 256, value_name = "MIB")]
    kdf_memory_mib: u32,
    /// Argon2id passes (minimum 2)
    #[arg(long, default_value_t = 3, value_name = "N")]
    kdf_iterations: u32,
    /// Argon2id lanes
    #[arg(long, default_value_t = 4, value_name = "N")]
    kdf_parallelism: u32,
    /// Measure this computer and pick the Argon2id memory that takes about this many
    /// milliseconds to unlock (overrides the three options above)
    #[arg(long, value_name = "MS")]
    calibrate: Option<u64>,
}

#[derive(Args, Clone)]
struct GenArgs {
    /// Number of characters
    #[arg(short, long, default_value_t = 20)]
    length: usize,
    /// Leave out symbols
    #[arg(long)]
    no_symbols: bool,
    /// Leave out digits
    #[arg(long)]
    no_digits: bool,
    /// Leave out capital letters
    #[arg(long)]
    no_uppercase: bool,
    /// Leave out lowercase letters
    #[arg(long)]
    no_lowercase: bool,
    /// Leave out look-alike characters (I l 1 O 0 o)
    #[arg(long)]
    avoid_ambiguous: bool,
    /// Make a passphrase of random words instead
    #[arg(long, conflicts_with_all = ["pin", "rules", "site"])]
    passphrase: bool,
    /// Words in a passphrase
    #[arg(long, default_value_t = 6, value_name = "N")]
    words: usize,
    /// Between passphrase words
    #[arg(long, default_value = "-", value_name = "TEXT")]
    separator: String,
    /// Capitalize each passphrase word
    #[arg(long)]
    capitalize: bool,
    /// Add a digit to the passphrase
    #[arg(long)]
    add_digit: bool,
    /// Make a numeric PIN of this many digits
    #[arg(long, value_name = "DIGITS", conflicts_with_all = ["rules", "site"])]
    pin: Option<usize>,
    /// Follow these password rules (Apple passwordrules syntax, such as
    /// "minlength: 8; maxlength: 16; required: digit")
    #[arg(long, value_name = "RULES", conflicts_with = "site")]
    rules: Option<String>,
    /// Follow the known password rules of this website, if any
    #[arg(long, value_name = "DOMAIN")]
    site: Option<String>,
}

impl GenArgs {
    /// The generator settings; `url` (an entry's address) picks site rules when the
    /// character options were left at their defaults.
    fn spec(&self, url: Option<&str>) -> GenSpec {
        if self.passphrase {
            GenSpec::Passphrase {
                words: self.words,
                separator: self.separator.clone(),
                capitalize: self.capitalize,
                add_digit: self.add_digit,
            }
        } else if let Some(length) = self.pin {
            GenSpec::Pin { length }
        } else if let Some(rules) = &self.rules {
            GenSpec::Rules { rules: rules.clone() }
        } else if let Some(site) = self.site.as_deref().or(if self.customized() { None } else { url }) {
            GenSpec::Site { site: site.to_owned() }
        } else {
            GenSpec::Random {
                length: self.length,
                lowercase: !self.no_lowercase,
                uppercase: !self.no_uppercase,
                digits: !self.no_digits,
                symbols: !self.no_symbols,
                avoid_ambiguous: self.avoid_ambiguous,
            }
        }
    }

    fn customized(&self) -> bool {
        self.length != 20
            || self.no_symbols
            || self.no_digits
            || self.no_uppercase
            || self.no_lowercase
            || self.avoid_ambiguous
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    Login,
    Token,
    Note,
}

#[derive(Args)]
struct AddArgs {
    /// A name for the entry, such as "GitHub"
    title: String,
    /// Website address
    #[arg(long)]
    url: Option<String>,
    /// Username or email
    #[arg(short, long)]
    username: Option<String>,
    /// What kind of secret this is
    #[arg(short, long, value_enum, default_value_t = KindArg::Login)]
    kind: KindArg,
    /// Generate the password instead of typing it, and print it once (uses the site's
    /// known password rules when --url is given)
    #[arg(short, long)]
    generate: bool,
    /// Also prompt for notes
    #[arg(long)]
    notes: bool,
    /// Also prompt for a TOTP secret (base32 or an otpauth:// link)
    #[arg(long)]
    totp: bool,
    #[command(flatten)]
    gen: GenArgs,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum FieldArg {
    Password,
    Username,
    Url,
    Notes,
    Totp,
    All,
}

#[derive(Args)]
struct GetArgs {
    /// Entry title, search term or id
    query: String,
    /// Which field to print
    #[arg(short, long, value_enum, default_value_t = FieldArg::Password)]
    field: FieldArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum CopyFieldArg {
    Password,
    Username,
    Url,
    Notes,
    Totp,
}

#[derive(Args)]
struct CopyArgs {
    /// Entry title, search term or id
    query: String,
    /// Which field to copy
    #[arg(short, long, value_enum, default_value_t = CopyFieldArg::Password)]
    field: CopyFieldArg,
}

#[derive(Args)]
struct EditArgs {
    /// Entry title, search term or id
    query: String,
    /// New title
    #[arg(long)]
    title: Option<String>,
    /// New website address ("" clears it)
    #[arg(long)]
    url: Option<String>,
    /// New username ("" clears it)
    #[arg(short, long)]
    username: Option<String>,
    /// Prompt for a new password
    #[arg(long, conflicts_with = "generate")]
    password: bool,
    /// Generate a new password and print it once
    #[arg(short, long)]
    generate: bool,
    /// Prompt for new notes (an empty answer clears them)
    #[arg(long)]
    notes: bool,
    /// Prompt for a new TOTP secret (an empty answer removes it)
    #[arg(long)]
    totp: bool,
    #[command(flatten)]
    gen: GenArgs,
}

#[derive(Args)]
struct RunArgs {
    /// VAR=QUERY or VAR=QUERY:FIELD (field: password, username, url, notes, totp)
    #[arg(short, long = "env", value_name = "VAR=QUERY[:FIELD]", required = true)]
    env: Vec<String>,
    /// The command to run, after `--`
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Subcommand)]
enum ExportFormat {
    /// A KeePass (KDBX 4) file, which KeePassXC and other KeePass apps open
    Kdbx {
        /// The file to create (it must not exist yet)
        file: PathBuf,
    },
}

// ---------- input ----------

/// Read a secret without echo from the terminal, or one line from stdin when piped.
fn read_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        return Ok(Zeroizing::new(
            rpassword::prompt_password(prompt).context("could not read from the terminal")?,
        ));
    }
    let mut line = Zeroizing::new(String::new());
    let n = io::stdin().lock().read_line(&mut line)?;
    if n == 0 {
        bail!("no input for \"{}\"", prompt.trim_end_matches([':', ' ']));
    }
    let keep = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(keep);
    Ok(line)
}

/// Ask for a new secret; on a terminal, ask twice and compare.
fn read_new_secret(prompt: &str, min_len: usize) -> Result<Zeroizing<String>> {
    let first = read_secret(prompt)?;
    if first.chars().count() < min_len.max(1) {
        if min_len > 1 {
            bail!("must be at least {min_len} characters");
        }
        bail!("cannot be empty");
    }
    if io::stdin().is_terminal() {
        let again = read_secret("Type it again: ")?;
        if *again != *first {
            bail!("the two entries did not match");
        }
    }
    Ok(first)
}

/// Read free text up to an empty line (or end of input).
fn read_notes() -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        eprintln!("Notes (finish with an empty line):");
    }
    let mut notes = Zeroizing::new(String::new());
    let stdin = io::stdin();
    let mut lock = stdin.lock();
    loop {
        let mut line = Zeroizing::new(String::new());
        if lock.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if trimmed.is_empty() {
            break;
        }
        if !notes.is_empty() {
            notes.push('\n');
        }
        notes.push_str(trimmed);
    }
    Ok(notes)
}

fn confirm(question: &str) -> Result<bool> {
    if !io::stdin().is_terminal() {
        bail!("refusing to ask for confirmation without a terminal; pass --yes");
    }
    eprint!("{question} [y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

fn print_generated(label: &str, value: &str) {
    eprintln!("{label}");
    println!("{value}");
}

// ---------- talking to the vault ----------

fn clipboard_for_this_process() -> Box<dyn Clipboard> {
    match std::env::var("AIKOTOBA_CLIPBOARD").as_deref() {
        Ok("memory") => Box::new(MemoryClipboard::default()),
        _ => clipboard::system(),
    }
}

/// The agent if one is running, else the vault file opened in this process.
enum Backend {
    Agent(Client),
    Local(Box<Service>),
}

impl Backend {
    fn connect(vault: &Path) -> Result<Backend> {
        if let Ok(c) = Client::connect(&paths::socket_for(vault)) {
            return Ok(Backend::Agent(c));
        }
        if !vault.exists() {
            bail!("no vault at {}; run `aiko init` first", vault.display());
        }
        Ok(Backend::Local(Box::new(Service::new(
            vault,
            ServiceOptions {
                clipboard: clipboard_for_this_process(),
                device: Box::new(device::NoDeviceKeys),
                allow_shutdown: false,
            },
        ))))
    }

    /// Connect and make sure the vault is unlocked, asking for the master password if needed.
    fn unlocked(vault: &Path) -> Result<Backend> {
        let mut b = Self::connect(vault)?;
        b.ensure_unlocked(true)?;
        Ok(b)
    }

    fn status(&mut self) -> Result<StatusInfo> {
        match self.call(Request::Status)? {
            Reply::Status(s) => Ok(s),
            other => Err(unexpected(other)),
        }
    }

    fn ensure_unlocked(&mut self, allow_touch_id: bool) -> Result<()> {
        let status = self.status()?;
        if !status.vault_exists {
            bail!("no vault at {}; run `aiko init` first", status.vault);
        }
        if !status.locked {
            return Ok(());
        }
        if allow_touch_id && status.touch_id_ready {
            eprintln!("Touch ID to unlock aikotoba...");
            match self.call_raw(Request::UnlockWithTouchId)? {
                Reply::Error { message, .. } => eprintln!("{message}"),
                _ => return Ok(()),
            }
        }
        let password = read_secret("Master password: ")?;
        self.call(Request::Unlock { password: Secret::from(password) })?;
        Ok(())
    }

    fn call_raw(&mut self, request: Request) -> Result<Reply> {
        match self {
            Backend::Agent(c) => c.call(&request).context("lost the connection to the aikotoba agent"),
            Backend::Local(s) => Ok(s.handle(request)),
        }
    }

    /// Send a request; an error reply becomes an error.
    fn call(&mut self, request: Request) -> Result<Reply> {
        match self.call_raw(request)? {
            Reply::Error { message, .. } => Err(anyhow!(message)),
            r => Ok(r),
        }
    }

    fn is_agent(&self) -> bool {
        matches!(self, Backend::Agent(_))
    }

    fn get(&mut self, query: &str) -> Result<EntryDetail> {
        match self.call(Request::Get { query: query.to_owned() })? {
            Reply::Entry { entry } => Ok(entry),
            other => Err(unexpected(other)),
        }
    }
}

fn unexpected(r: Reply) -> anyhow::Error {
    anyhow!("unexpected reply: {r:?}")
}

/// Start `aiko agent` in the background, detached from this terminal.
fn spawn_agent(vault: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("cannot find the aiko program")?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--vault")
        .arg(vault)
        .arg("agent")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe. It detaches the agent from this terminal so it
    // keeps running after the shell closes.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().context("could not start the agent")?;
    let socket = paths::socket_for(vault);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if aikotoba_agent::client::is_running(&socket) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    bail!("the agent did not start");
}

// ---------- commands ----------

fn calibrate(target_ms: u64) -> Result<KdfParams> {
    // Fix 3 passes and 4 lanes; find the memory that takes about target_ms, between the
    // OWASP minimum and 2 GiB.
    let salt = [0u8; aikotoba_core::crypto::SALT_LEN];
    let time = |mib: u32| -> Result<u64> {
        let p = KdfParams { memory_kib: mib * 1024, iterations: 3, parallelism: 4 };
        let t = Instant::now();
        aikotoba_core::crypto::derive_key(b"calibration", &salt, &p)?;
        Ok((t.elapsed().as_millis() as u64).max(1))
    };
    let mut mib = 32u32;
    let mut ms = time(mib)?;
    while ms * 2 <= target_ms && mib < 2048 {
        mib *= 2;
        ms = time(mib)?;
    }
    let scaled = ((mib as u64 * target_ms) / ms).clamp(19, 2048) as u32;
    eprintln!("Argon2id: {scaled} MiB, 3 passes, 4 lanes (about {target_ms} ms on this computer).");
    Ok(KdfParams { memory_kib: scaled * 1024, iterations: 3, parallelism: 4 })
}

fn cmd_init(path: &Path, args: InitArgs) -> Result<()> {
    if path.exists() {
        bail!("a vault already exists at {}", path.display());
    }
    let kdf = match args.calibrate {
        Some(ms) => calibrate(ms.clamp(100, 10_000))?,
        None => KdfParams {
            memory_kib: args.kdf_memory_mib.saturating_mul(1024),
            iterations: args.kdf_iterations,
            parallelism: args.kdf_parallelism,
        },
    };
    if !kdf.meets_minimum() {
        bail!("Argon2id settings are below the OWASP minimum (19 MiB, 2 passes, 1 lane)");
    }
    if !kdf.within_limits() {
        bail!("Argon2id settings are above the maximum (4096 MiB, 32 passes, 64 lanes)");
    }
    eprintln!("Creating a vault at {}", path.display());
    let password = read_new_secret(
        &format!("Choose a master password ({MIN_MASTER_LEN}+ characters): "),
        MIN_MASTER_LEN,
    )?;
    let (_vault, phrase) = Vault::create(path, &password, kdf)?;
    eprintln!();
    eprintln!("Vault created. This is your recovery phrase:");
    eprintln!();
    for (i, chunk) in phrase.words().collect::<Vec<_>>().chunks(6).enumerate() {
        let line: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(j, w)| format!("{:>2}. {:<9}", i * 6 + j + 1, w))
            .collect();
        eprintln!("  {}", line.join(" "));
    }
    eprintln!();
    eprintln!("Write it on paper and keep it somewhere safe. It is the only way back in if you");
    eprintln!("forget your master password, and it will not be shown again.");
    Ok(())
}

fn cmd_unlock(path: &Path, password_only: bool) -> Result<()> {
    if !path.exists() {
        bail!("no vault at {}; run `aiko init` first", path.display());
    }
    if !aikotoba_agent::client::is_running(&paths::socket_for(path)) {
        spawn_agent(path)?;
    }
    let mut b = Backend::connect(path)?;
    b.ensure_unlocked(!password_only)?;
    let s = b.status()?;
    let lock = match s.seconds_until_lock {
        Some(secs) => format!("; it locks after {} minutes without use", secs.div_ceil(60)),
        None => String::new(),
    };
    eprintln!("Unlocked ({} entries){lock}.", s.entries);
    Ok(())
}

fn cmd_status(path: &Path) -> Result<()> {
    let mut c = match Client::connect(&paths::socket_for(path)) {
        Ok(c) => c,
        Err(_) => {
            println!("agent:    not running");
            println!(
                "vault:    {}{}",
                path.display(),
                if path.exists() { "" } else { " (not created yet)" }
            );
            return Ok(());
        }
    };
    let s = match c.call(&Request::Status)? {
        Reply::Status(s) => s,
        other => return Err(unexpected(other)),
    };
    println!("agent:    running (version {})", s.version);
    println!("vault:    {}", s.vault);
    if s.locked {
        println!("state:    locked");
    } else {
        println!("state:    unlocked, {} entries", s.entries);
    }
    if let Some(secs) = s.seconds_until_lock {
        println!("locks in: {}:{:02}", secs / 60, secs % 60);
    }
    let touch = match (s.touch_id_available, s.touch_id_enabled, s.touch_id_ready) {
        (false, _, _) => "not available on this computer",
        (true, false, _) => "off (turn on with `aiko touch-id on`)",
        (true, true, true) => "on",
        (true, true, false) => "on (master password needed once after a restart or 14 days)",
    };
    println!("touch id: {touch}");
    println!("ssh:      export SSH_AUTH_SOCK={}", shell_quote(&paths::ssh_socket_for(path).display().to_string()));
    if s.pending_pairings > 0 {
        println!("browser:  {} waiting for approval (`aiko browser list`)", s.pending_pairings);
    }
    Ok(())
}

fn cmd_agent(path: &Path, action: Option<AgentAction>) -> Result<()> {
    let socket = paths::socket_for(path);
    match action {
        Some(AgentAction::Stop) => {
            let mut c = Client::connect(&socket).context("the agent is not running")?;
            match c.call(&Request::Shutdown)? {
                Reply::Error { message, .. } => bail!(message),
                _ => eprintln!("Agent stopped."),
            }
            Ok(())
        }
        Some(AgentAction::Start) => {
            if !path.exists() {
                bail!("no vault at {}; run `aiko init` first", path.display());
            }
            if aikotoba_agent::client::is_running(&socket) {
                eprintln!("The agent is already running.");
                return Ok(());
            }
            spawn_agent(path)?;
            eprintln!("Agent started (locked). Unlock it with `aiko unlock`.");
            Ok(())
        }
        None => {
            if !path.exists() {
                bail!("no vault at {}; run `aiko init` first", path.display());
            }
            let service = Service::new(
                path,
                ServiceOptions { clipboard: clipboard_for_this_process(), ..Default::default() },
            );
            let ssh = paths::ssh_socket_for(path);
            let agent = Agent::start(service, &socket, Some(&ssh))
                .with_context(|| format!("cannot listen on {}", socket.display()))?;
            eprintln!("aikotoba agent listening on {}", socket.display());
            if let Some(p) = agent.ssh_socket() {
                eprintln!("SSH agent: export SSH_AUTH_SOCK={}", p.display());
            }
            agent.wait();
            Ok(())
        }
    }
}

fn entry_kind(k: KindArg) -> Kind {
    match k {
        KindArg::Login => Kind::Login,
        KindArg::Token => Kind::Token,
        KindArg::Note => Kind::Note,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Login => "login",
        Kind::Token => "token",
        Kind::Note => "note",
        Kind::Ssh => "ssh",
    }
}

fn opt_secret(z: Zeroizing<String>) -> Option<Secret> {
    if z.is_empty() {
        None
    } else {
        Some(Secret::from(z))
    }
}

fn cmd_add(path: &Path, args: AddArgs) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let kind = entry_kind(args.kind);
    let mut generated = None;
    let secret = match kind {
        Kind::Note => None,
        _ if args.generate => {
            let pw = args.gen.spec(args.url.as_deref()).generate()?.0;
            generated = Some(pw.clone());
            Some(pw)
        }
        Kind::Token => Some(read_new_secret("Token: ", 1)?),
        _ => Some(read_new_secret("Password for the entry: ", 1)?),
    };
    let notes = if kind == Kind::Note || args.notes { opt_secret(read_notes()?) } else { None };
    let totp = if args.totp { opt_secret(read_secret("TOTP secret or otpauth:// link: ")?) } else { None };
    let title = args.title.clone();
    let id = match b.call(Request::Add {
        entry: EntryInput {
            kind,
            title: args.title,
            url: args.url,
            username: args.username,
            secret: secret.map(Secret::from),
            notes,
            totp,
        },
    })? {
        Reply::Added { id } => id,
        other => return Err(unexpected(other)),
    };
    eprintln!("Added \"{title}\" ({}).", &id[..8.min(id.len())]);
    if let Some(pw) = generated {
        print_generated("Generated password:", &pw);
    }
    Ok(())
}

fn cmd_get(path: &Path, args: GetArgs) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let e = b.get(&args.query)?;
    let title = e.summary.title.clone();
    let missing = |what: &str| anyhow!("\"{title}\" has no {what}");
    let mut out = io::stdout().lock();
    match args.field {
        FieldArg::Password => writeln!(out, "{}", e.secret.ok_or_else(|| missing("password"))?.as_str())?,
        FieldArg::Username => writeln!(out, "{}", e.summary.username.ok_or_else(|| missing("username"))?)?,
        FieldArg::Url => writeln!(out, "{}", e.summary.url.ok_or_else(|| missing("URL"))?)?,
        FieldArg::Notes => writeln!(out, "{}", e.notes.ok_or_else(|| missing("notes"))?.as_str())?,
        FieldArg::Totp => writeln!(out, "{}", e.totp_code.ok_or_else(|| missing("TOTP secret"))?.as_str())?,
        FieldArg::All => {
            let s = &e.summary;
            writeln!(out, "id:       {}", s.id)?;
            writeln!(out, "title:    {}", s.title)?;
            writeln!(out, "kind:     {}", kind_name(s.kind))?;
            if let Some(u) = &s.url {
                writeln!(out, "url:      {u}")?;
            }
            if let Some(u) = &s.username {
                writeln!(out, "username: {u}")?;
            }
            if let Some(x) = &e.secret {
                if s.kind == Kind::Ssh {
                    writeln!(out, "private key: hidden (`aiko get {} -f password` prints it)", &s.id[..8])?;
                } else {
                    writeln!(out, "secret:   {}", x.as_str())?;
                }
            }
            if let Some(k) = &e.public_key {
                writeln!(out, "public key: {k}")?;
            }
            if let Some(c) = &e.totp_code {
                writeln!(out, "totp:     {}", c.as_str())?;
            }
            for a in &s.attachments {
                writeln!(out, "attached: {} ({} bytes)", a.name, a.size)?;
            }
            if let Some(n) = &e.notes {
                writeln!(out, "notes:\n{}", n.as_str())?;
            }
        }
    }
    Ok(())
}

fn cmd_copy(path: &Path, args: CopyArgs) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let field = match args.field {
        CopyFieldArg::Password => Field::Password,
        CopyFieldArg::Username => Field::Username,
        CopyFieldArg::Url => Field::Url,
        CopyFieldArg::Notes => Field::Notes,
        CopyFieldArg::Totp => Field::Totp,
    };
    let (what, after) = match b.call(Request::Copy { query: args.query, field })? {
        Reply::Copied { what, clear_after_seconds } => (what, clear_after_seconds),
        other => return Err(unexpected(other)),
    };
    if after == 0 {
        eprintln!("Copied the {what}.");
        return Ok(());
    }
    eprintln!("Copied the {what}. The clipboard clears in {after} seconds.");
    if let Backend::Local(service) = &mut b {
        // No agent to clear it later, so this process waits and clears it.
        if io::stderr().is_terminal() {
            eprintln!("(Waiting to clear it. Ctrl-C leaves it on the clipboard.)");
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(after as u64 + 1) {
            thread::sleep(Duration::from_millis(250));
            service.tick();
        }
    }
    Ok(())
}

fn cmd_totp(path: &Path, query: String) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    match b.call(Request::Totp { query })? {
        Reply::Totp { code, remaining_seconds } => {
            println!("{}", code.as_str());
            if io::stderr().is_terminal() {
                eprintln!("valid for {remaining_seconds} more seconds");
            }
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}

fn cmd_list(path: &Path, query: Option<String>) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let hits = match b.call(Request::List { query: query.unwrap_or_default() })? {
        Reply::Entries { entries } => entries,
        other => return Err(unexpected(other)),
    };
    if hits.is_empty() {
        eprintln!("No entries.");
        return Ok(());
    }
    let tw = hits.iter().map(|e| e.title.chars().count()).max().unwrap_or(5).clamp(5, 40);
    let uw = hits
        .iter()
        .map(|e| e.username.as_deref().unwrap_or("").chars().count())
        .max()
        .unwrap_or(8)
        .clamp(8, 32);
    let mut out = io::stdout().lock();
    writeln!(out, "{:<8}  {:<5}  {:<tw$}  {:<uw$}  URL", "ID", "KIND", "TITLE", "USERNAME")?;
    for e in hits {
        let mut extra = String::new();
        if e.has_totp {
            extra.push_str("  [2fa]");
        }
        if !e.attachments.is_empty() {
            extra.push_str(&format!("  [{} file(s)]", e.attachments.len()));
        }
        writeln!(
            out,
            "{:<8}  {:<5}  {:<tw$}  {:<uw$}  {}{extra}",
            &e.id[..8.min(e.id.len())],
            kind_name(e.kind),
            e.title,
            e.username.as_deref().unwrap_or(""),
            e.url.as_deref().unwrap_or(""),
        )?;
    }
    Ok(())
}

fn cmd_edit(path: &Path, args: EditArgs) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let e = b.get(&args.query)?;
    let (id, title, url) = (e.summary.id, e.summary.title, e.summary.url);
    let mut generated = None;
    let secret = if args.generate {
        let pw = args.gen.spec(args.url.as_deref().or(url.as_deref())).generate()?.0;
        generated = Some(pw.clone());
        Some(Secret::from(pw))
    } else if args.password {
        Some(Secret::from(read_new_secret("New password: ", 1)?))
    } else {
        None
    };
    let notes = if args.notes { Some(Secret::from(read_notes()?)) } else { None };
    let totp = if args.totp {
        Some(Secret::from(read_secret("New TOTP secret (empty removes it): ")?))
    } else {
        None
    };
    let changes = EditInput { title: args.title, url: args.url, username: args.username, secret, notes, totp };
    if changes.is_empty() {
        bail!("nothing to change; see `aiko edit --help`");
    }
    b.call(Request::Edit { id, changes })?;
    eprintln!("Updated \"{title}\".");
    if let Some(pw) = generated {
        print_generated("New generated password:", &pw);
    }
    Ok(())
}

fn cmd_rm(path: &Path, query: String, yes: bool) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let e = b.get(&query)?;
    let label = match &e.summary.username {
        Some(u) => format!("\"{}\" ({u})", e.summary.title),
        None => format!("\"{}\"", e.summary.title),
    };
    if !yes && !confirm(&format!("Delete {label}?"))? {
        eprintln!("Kept it.");
        return Ok(());
    }
    b.call(Request::Remove { id: e.summary.id })?;
    eprintln!("Deleted {label}. The previous vault file is in the backups folder.");
    Ok(())
}

fn cmd_gen(args: GenArgs) -> Result<()> {
    let (pw, bits) = args.spec(None).generate()?;
    println!("{}", pw.as_str());
    if io::stderr().is_terminal() {
        eprintln!("about {bits:.0} bits of entropy");
    }
    Ok(())
}

fn cmd_import_google(path: &Path, args: ImportGoogleArgs) -> Result<()> {
    let file = fs::File::open(&args.file).with_context(|| format!("cannot open {}", args.file.display()))?;
    let (logins, empty) = parse_google_csv(io::BufReader::new(file))?;
    let skipped = if empty > 0 { format!(" ({empty} rows without a password skipped)") } else { String::new() };
    eprintln!("Read {} logins from {}{skipped}.", logins.len(), args.file.display());
    let mut b = Backend::unlocked(path)?;
    let policy = match args.on_conflict {
        OnConflict::KeepBoth => Policy::KeepBoth,
        OnConflict::Skip => Policy::Skip,
        OnConflict::Replace => Policy::Replace,
    };
    let logins = logins
        .into_iter()
        .map(|l| LoginInput {
            title: l.title,
            url: l.url,
            username: l.username,
            password: Secret::from(l.password),
            notes: l.notes.map(Secret::from),
        })
        .collect();
    let reply = b.call(Request::Import { logins, policy, dry_run: args.dry_run })?;
    let Reply::Imported { added, duplicates, replaced, empty: _, conflicts } = reply else {
        return Err(unexpected(reply));
    };
    let would = if args.dry_run { "would be " } else { "" };
    eprintln!("{added} {would}added, {duplicates} already in the vault, {replaced} {would}updated.");
    if !conflicts.is_empty() {
        let what = match policy {
            Policy::KeepBoth => "kept both, the imported one marked \"(imported)\"",
            Policy::Skip => "kept the vault's password",
            Policy::Replace => "",
        };
        eprintln!("{} with a different password than the vault has ({what}):", conflicts.len());
        for c in &conflicts {
            eprintln!("  - {c}");
        }
        eprintln!("`aiko audit` lists duplicates to clean up.");
    }
    if args.dry_run {
        eprintln!("Nothing was changed.");
    } else if args.delete_file {
        fs::remove_file(&args.file)
            .with_context(|| format!("imported, but could not delete {}", args.file.display()))?;
        eprintln!("Deleted {}.", args.file.display());
    } else {
        eprintln!(
            "{} still holds every password in plain text; delete it when you're done.",
            args.file.display()
        );
    }
    Ok(())
}

fn cmd_audit(path: &Path) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let a = match b.call(Request::Audit)? {
        Reply::Audit(a) => a,
        other => return Err(unexpected(other)),
    };
    println!("Checked {} logins.", a.checked);
    if a.reused.is_empty() && a.weak.is_empty() && a.duplicates.is_empty() {
        println!("No reused, weak or duplicate passwords.");
        return Ok(());
    }
    if !a.reused.is_empty() {
        println!("\nThe same password is used by:");
        for g in &a.reused {
            println!("  - {}", g.join(", "));
        }
    }
    if !a.weak.is_empty() {
        println!("\nWeak passwords (under 60 bits):");
        for (label, bits) in &a.weak {
            println!("  - {label}: about {bits:.0} bits");
        }
    }
    if !a.duplicates.is_empty() {
        println!("\nMore than one entry for the same site and username:");
        for g in &a.duplicates {
            println!("  - {}", g.join(", "));
        }
    }
    println!("\nReplace a password with `aiko edit <entry> --generate`.");
    Ok(())
}

fn cmd_run(path: &Path, args: RunArgs) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    let mut vars = Vec::new();
    for spec in &args.env {
        let (var, rest) = spec
            .split_once('=')
            .ok_or_else(|| anyhow!("--env needs VAR=QUERY, got \"{spec}\""))?;
        let valid = !var.is_empty()
            && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !var.starts_with(|c: char| c.is_ascii_digit());
        if !valid {
            bail!("\"{var}\" is not a valid environment variable name");
        }
        let (query, field) = match rest.rsplit_once(':') {
            Some((q, f)) if ["password", "username", "url", "notes", "totp"].contains(&f) => (q, f),
            _ => (rest, "password"),
        };
        let e = b.get(query)?;
        let title = e.summary.title.clone();
        let none = |what: &str| anyhow!("\"{title}\" has no {what}");
        let value: Zeroizing<String> = match field {
            "username" => Zeroizing::new(e.summary.username.ok_or_else(|| none("username"))?),
            "url" => Zeroizing::new(e.summary.url.ok_or_else(|| none("URL"))?),
            "notes" => e.notes.ok_or_else(|| none("notes"))?.into_zeroizing(),
            "totp" => e.totp_code.ok_or_else(|| none("TOTP secret"))?.into_zeroizing(),
            _ => e.secret.ok_or_else(|| none("secret"))?.into_zeroizing(),
        };
        vars.push((var.to_owned(), value));
    }
    drop(b);
    let mut cmd = std::process::Command::new(&args.command[0]);
    cmd.args(&args.command[1..]);
    for (k, v) in &vars {
        cmd.env(k, v.as_str());
    }
    // Replace this process, so the secrets live only in the command's environment.
    let err = cmd.exec();
    Err(anyhow!("cannot run {}: {err}", args.command[0]))
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

fn cmd_attach(path: &Path, action: AttachAction) -> Result<()> {
    let mut b = Backend::unlocked(path)?;
    match action {
        AttachAction::Add { query, file } => {
            let data = Zeroizing::new(fs::read(&file).with_context(|| format!("cannot read {}", file.display()))?);
            let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("attachment").to_owned();
            b.call(Request::AttachAdd { id: query, name: name.clone(), data_base64: B64.encode(&*data) })?;
            eprintln!("Attached {name}.");
        }
        AttachAction::Get { query, name, output } => {
            let (name, data) = match b.call(Request::AttachGet { id: query, attachment: name })? {
                Reply::Attachment { name, data_base64 } => {
                    (name, Zeroizing::new(B64.decode(data_base64.as_bytes())?))
                }
                other => return Err(unexpected(other)),
            };
            match output {
                Some(p) if p.as_os_str() == "-" => io::stdout().write_all(&data)?,
                Some(p) => {
                    write_private(&p, &data)?;
                    eprintln!("Wrote {}.", p.display());
                }
                None => {
                    // Only the file name, never a path the entry might carry.
                    let safe = Path::new(&name).file_name().map(PathBuf::from).unwrap_or_else(|| "attachment".into());
                    write_private(&safe, &data)?;
                    eprintln!("Wrote {}.", safe.display());
                }
            }
        }
        AttachAction::Rm { query, name } => {
            b.call(Request::AttachRemove { id: query, attachment: name })?;
            eprintln!("Removed.");
        }
    }
    Ok(())
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+:@".contains(c)) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn cmd_ssh(path: &Path, action: SshAction) -> Result<()> {
    match action {
        SshAction::Env => {
            println!("export SSH_AUTH_SOCK={}", shell_quote(&paths::ssh_socket_for(path).display().to_string()));
            Ok(())
        }
        SshAction::Add { title, file } => {
            let mut b = Backend::unlocked(path)?;
            let mut pem = Zeroizing::new(String::new());
            fs::File::open(&file)
                .with_context(|| format!("cannot open {}", file.display()))?
                .read_to_string(&mut pem)?;
            if aikotoba_agent::ssh::is_encrypted(&pem) {
                let pass = read_secret("Passphrase of the key: ")?;
                pem = aikotoba_agent::ssh::decrypt_private(&pem, &pass).map_err(|m| anyhow!(m))?;
            }
            let id = match b.call(Request::Add {
                entry: EntryInput {
                    kind: Kind::Ssh,
                    title: title.clone(),
                    secret: Some(Secret::from(pem)),
                    ..Default::default()
                },
            })? {
                Reply::Added { id } => id,
                other => return Err(unexpected(other)),
            };
            let key = b.get(&id)?;
            eprintln!("Stored \"{title}\". Its public key:");
            println!("{}", key.public_key.unwrap_or_default());
            eprintln!(
                "The vault keeps the private key encrypted. Once ssh works through the aikotoba agent, you can delete {}.",
                file.display()
            );
            Ok(())
        }
        SshAction::List => {
            let mut b = Backend::unlocked(path)?;
            match b.call(Request::SshKeys)? {
                Reply::SshKeys { keys } if keys.is_empty() => {
                    eprintln!("No SSH keys. Add one with `aiko ssh add <name> <file>`.")
                }
                Reply::SshKeys { keys } => {
                    for k in keys {
                        println!("{}  {}  {}", &k.id[..8.min(k.id.len())], k.fingerprint, k.title);
                    }
                }
                other => return Err(unexpected(other)),
            }
            if !b.is_agent() {
                eprintln!("The SSH agent runs with `aiko unlock` or the menu-bar app; then `eval $(aiko ssh env)`.");
            }
            Ok(())
        }
    }
}

fn need_agent(b: &Backend, what: &str) -> Result<()> {
    if !b.is_agent() {
        bail!("{what} works through the agent; run `aiko unlock` (or open the menu-bar app) first");
    }
    Ok(())
}

fn cmd_touch_id(path: &Path, state: OnOff) -> Result<()> {
    let mut b = Backend::connect(path)?;
    need_agent(&b, "Touch ID")?;
    b.ensure_unlocked(false)?;
    match state {
        OnOff::On => {
            b.call(Request::TouchIdEnable)?;
            eprintln!("Touch ID is on. The master password is still needed after a restart and every 14 days.");
        }
        OnOff::Off => {
            b.call(Request::TouchIdDisable)?;
            eprintln!("Touch ID is off.");
        }
    }
    Ok(())
}

fn cmd_browser(path: &Path, action: BrowserAction) -> Result<()> {
    if let BrowserAction::InstallHost { host, extension_id } = action {
        return install_host(host, &extension_id);
    }
    let mut b = Backend::connect(path)?;
    need_agent(&b, "browser pairing")?;
    b.ensure_unlocked(true)?;
    match action {
        BrowserAction::List => match b.call(Request::Pairings)? {
            Reply::Pairings { paired, pending } => {
                if pending.is_empty() && paired.is_empty() {
                    println!("No browsers. Click the aikotoba button in Chrome to pair it.");
                }
                for p in pending {
                    println!(
                        "waiting: {}  code {}  ({} s left; approve with `aiko browser approve {}`)",
                        p.name, p.code, p.seconds_left, p.code
                    );
                }
                for p in paired {
                    println!("paired:  {}  ({})", p.name, p.id);
                }
            }
            other => return Err(unexpected(other)),
        },
        BrowserAction::Approve { code } => {
            b.call(Request::PairApprove { code })?;
            eprintln!("Paired. The browser can fill logins while aikotoba is unlocked.");
        }
        BrowserAction::Deny { code } => {
            b.call(Request::PairDeny { code })?;
            eprintln!("Refused.");
        }
        BrowserAction::Remove { id } => {
            b.call(Request::PairRemove { id })?;
            eprintln!("Unpaired.");
        }
        BrowserAction::InstallHost { .. } => unreachable!(),
    }
    Ok(())
}

/// Folders where Chromium-based browsers look for native messaging host manifests.
fn chrome_host_dirs() -> Vec<PathBuf> {
    let Some(home) = dirs::home_dir() else { return Vec::new() };
    let (base, browsers): (PathBuf, &[&str]) = if cfg!(target_os = "macos") {
        (
            home.join("Library/Application Support"),
            &["Google/Chrome", "Google/Chrome Beta", "Chromium", "BraveSoftware/Brave-Browser", "Microsoft Edge"],
        )
    } else {
        (home.join(".config"), &["google-chrome", "chromium", "BraveSoftware/Brave-Browser"])
    };
    browsers
        .iter()
        .map(|b| base.join(b))
        .filter(|p| p.exists())
        .map(|p| p.join("NativeMessagingHosts"))
        .collect()
}

fn install_host(host: Option<PathBuf>, extension_id: &str) -> Result<()> {
    if extension_id.len() != 32 || !extension_id.chars().all(|c| ('a'..='p').contains(&c)) {
        bail!("\"{extension_id}\" is not a Chrome extension id (32 letters from a to p)");
    }
    let host = match host {
        Some(h) => h,
        None => std::env::current_exe()?.with_file_name("aikotoba-host"),
    };
    let host = fs::canonicalize(&host).with_context(|| {
        format!("cannot find the native host at {}; build it with `cargo build --release`", host.display())
    })?;
    let manifest = serde_json::json!({
        "name": HOST_NAME,
        "description": "aikotoba password manager",
        "path": host,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    });
    let dirs = chrome_host_dirs();
    if dirs.is_empty() {
        bail!("no Chrome profile folder found; open Chrome once, then run this again");
    }
    for d in dirs {
        fs::create_dir_all(&d)?;
        let p = d.join(format!("{HOST_NAME}.json"));
        fs::write(&p, serde_json::to_vec_pretty(&manifest)?)?;
        eprintln!("Wrote {}", p.display());
    }
    if extension_id != aikotoba_agent::paths::EXTENSION_ID.trim() {
        // Let the host accept this extension too.
        if let Some(f) = aikotoba_agent::paths::extra_extension_ids_file() {
            let mut ids = fs::read_to_string(&f).unwrap_or_default();
            if !ids.lines().any(|l| l.trim() == extension_id) {
                ids.push_str(extension_id);
                ids.push('\n');
                if let Some(d) = f.parent() {
                    fs::create_dir_all(d)?;
                }
                fs::write(&f, ids)?;
                eprintln!("Allowed extension {extension_id} in {}", f.display());
            }
        }
    }
    eprintln!("Restart Chrome if it was open.");
    Ok(())
}

fn cmd_settings(path: &Path, args: SettingsArgs) -> Result<()> {
    let mut b = Backend::connect(path)?;
    let mut s = match b.call(Request::GetSettings)? {
        Reply::Settings { settings } => settings,
        other => return Err(unexpected(other)),
    };
    let change = args.auto_lock.is_some()
        || args.clipboard.is_some()
        || args.hotkey.is_some()
        || args.lock_on_sleep.is_some();
    if let Some(m) = args.auto_lock {
        s.auto_lock_minutes = m;
    }
    if let Some(c) = args.clipboard {
        s.clipboard_clear_seconds = c;
    }
    if let Some(h) = args.hotkey {
        s.hotkey = h;
    }
    if let Some(l) = args.lock_on_sleep {
        s.lock_on_sleep = l == OnOff::On;
    }
    if change {
        s = match b.call(Request::SetSettings { settings: s })? {
            Reply::Settings { settings } => settings,
            Reply::Ok => match b.call(Request::GetSettings)? {
                Reply::Settings { settings } => settings,
                other => return Err(unexpected(other)),
            },
            other => return Err(unexpected(other)),
        };
    }
    let mins = if s.auto_lock_minutes == 0 { "never".to_owned() } else { format!("{} min", s.auto_lock_minutes) };
    let clip = if s.clipboard_clear_seconds == 0 { "never".to_owned() } else { format!("{} s", s.clipboard_clear_seconds) };
    println!("auto-lock:        {mins}");
    println!("clear clipboard:  {clip}");
    println!("quick search key: {}", s.hotkey);
    println!("lock on sleep:    {}", if s.lock_on_sleep { "on" } else { "off" });
    Ok(())
}

fn cmd_export_kdbx(path: &Path, file: PathBuf) -> Result<()> {
    let file = if file.is_absolute() { file } else { std::env::current_dir()?.join(file) };
    if file.exists() {
        bail!("{} already exists; choose a new file name", file.display());
    }
    let mut b = Backend::connect(path)?;
    let master = read_secret("Master password: ")?;
    if b.status()?.locked {
        b.call(Request::Unlock { password: Secret::new(master.as_str()) })?;
    }
    let export = read_new_secret("Password for the KeePass file (12+ characters): ", 12)?;
    let reply = b.call(Request::ExportKdbx {
        path: file.to_string_lossy().into_owned(),
        master_password: Secret::from(master),
        export_password: Secret::from(export),
    })?;
    match reply {
        Reply::Exported { entries, attachments } => {
            eprintln!("Wrote {entries} entries and {attachments} attachments to {}.", file.display());
            eprintln!("The file holds every secret in readable form once opened: keep it safe, and delete it when you are done.");
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}

fn cmd_passwd(path: &Path) -> Result<()> {
    let mut b = Backend::connect(path)?;
    let current = read_secret("Current master password: ")?;
    if b.status()?.locked {
        b.call(Request::Unlock { password: Secret::new(current.as_str()) })?;
    }
    let new = read_new_secret(&format!("New master password ({MIN_MASTER_LEN}+ characters): "), MIN_MASTER_LEN)?;
    b.call(Request::ChangePassword { current_password: Secret::from(current), new_password: Secret::from(new) })?;
    eprintln!("Master password changed. Your recovery phrase still works.");
    Ok(())
}

fn cmd_recover(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!("no vault at {}", path.display());
    }
    let phrase = read_secret("Recovery phrase (24 words): ")?;
    let mut vault = match Vault::unlock_with_recovery(path, &phrase) {
        Err(aikotoba_core::Error::InUse) => {
            bail!("the vault is open in the agent or the menu-bar app; stop it first (`aiko agent stop`, or Quit in the app)")
        }
        r => r?,
    };
    eprintln!("Recovery phrase accepted.");
    let new = read_new_secret(&format!("New master password ({MIN_MASTER_LEN}+ characters): "), MIN_MASTER_LEN)?;
    let kdf = vault.password_kdf().unwrap_or_default();
    vault.change_password(&new, kdf)?;
    eprintln!("Master password reset.");
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let path = match cli.vault {
        Some(p) => p,
        None => paths::default_vault().context("cannot find your user data directory; pass --vault")?,
    };
    match cli.command {
        Command::Init(a) => cmd_init(&path, a),
        Command::Unlock { password } => cmd_unlock(&path, password),
        Command::Lock => {
            match Client::connect(&paths::socket_for(&path)) {
                Ok(mut c) => match c.call(&Request::Lock)? {
                    Reply::Error { message, .. } => bail!(message),
                    _ => eprintln!("Locked."),
                },
                Err(_) => eprintln!("The agent is not running, so nothing is unlocked."),
            }
            Ok(())
        }
        Command::Status => cmd_status(&path),
        Command::Agent { action } => cmd_agent(&path, action),
        Command::Add(a) => cmd_add(&path, a),
        Command::Get(a) => cmd_get(&path, a),
        Command::Copy(a) => cmd_copy(&path, a),
        Command::Totp { query } => cmd_totp(&path, query),
        Command::List { query } => cmd_list(&path, query),
        Command::Edit(a) => cmd_edit(&path, a),
        Command::Rm { query, yes } => cmd_rm(&path, query, yes),
        Command::Gen(a) => cmd_gen(a),
        Command::Import { source: ImportSource::Google(a) } => cmd_import_google(&path, a),
        Command::Export { format: ExportFormat::Kdbx { file } } => cmd_export_kdbx(&path, file),
        Command::Audit => cmd_audit(&path),
        Command::Run(a) => cmd_run(&path, a),
        Command::Attach { action } => cmd_attach(&path, action),
        Command::Ssh { action } => cmd_ssh(&path, action),
        Command::TouchId { state } => cmd_touch_id(&path, state),
        Command::Browser { action } => cmd_browser(&path, action),
        Command::Settings(a) => cmd_settings(&path, a),
        Command::Passwd => cmd_passwd(&path),
        Command::Recover => cmd_recover(&path),
        Command::Where => {
            println!("{}", path.display());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    aikotoba_agent::server::disable_core_dumps();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aiko: {e:#}");
            ExitCode::FAILURE
        }
    }
}
