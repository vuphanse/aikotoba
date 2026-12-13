//! `aiko`, the aikotoba command-line vault.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aikotoba_core::{
    generator, EntryKind, EntryUpdate, GeneratorOptions, KdfParams, NewEntry, Vault,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

/// Shortest master password `aiko init` accepts.
const MIN_MASTER_LEN: usize = 12;

#[derive(Parser)]
#[command(
    name = "aiko",
    version,
    about = "aikotoba: a local, encrypted password vault",
    long_about = "aikotoba keeps passwords, API tokens and notes in one encrypted file on this \
                  computer. Nothing is sent over the network.\n\nPasswords are read from the \
                  terminal without echo. When stdin is not a terminal (scripts, tests), each \
                  prompt reads one line from stdin instead."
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
    /// Add a login, token or note
    Add(AddArgs),
    /// Print an entry's password (or another field) to stdout
    Get(GetArgs),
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
    /// Generate a strong password (no vault needed)
    Gen(GenArgs),
    /// Change the master password
    Passwd,
    /// Unlock with the 24-word recovery phrase and set a new master password
    Recover,
    /// Show where the vault file is
    Where,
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
}

impl GenArgs {
    fn options(&self) -> GeneratorOptions {
        GeneratorOptions {
            length: self.length,
            lowercase: !self.no_lowercase,
            uppercase: !self.no_uppercase,
            digits: !self.no_digits,
            symbols: !self.no_symbols,
            avoid_ambiguous: self.avoid_ambiguous,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Kind {
    Login,
    Token,
    Note,
}

impl From<Kind> for EntryKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Login => EntryKind::Login,
            Kind::Token => EntryKind::Token,
            Kind::Note => EntryKind::Note,
        }
    }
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
    #[arg(short, long, value_enum, default_value_t = Kind::Login)]
    kind: Kind,
    /// Generate the password instead of typing it, and print it once
    #[arg(short, long)]
    generate: bool,
    /// Also prompt for notes
    #[arg(long)]
    notes: bool,
    #[command(flatten)]
    gen: GenArgs,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Field {
    Password,
    Username,
    Url,
    Notes,
    All,
}

#[derive(Args)]
struct GetArgs {
    /// Entry title, search term or id
    query: String,
    /// Which field to print
    #[arg(short, long, value_enum, default_value_t = Field::Password)]
    field: Field,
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
    #[command(flatten)]
    gen: GenArgs,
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

fn optional(s: Option<String>) -> Option<Option<String>> {
    s.map(|v| if v.is_empty() { None } else { Some(v) })
}

// ---------- commands ----------

fn default_vault_path() -> Result<PathBuf> {
    let base = dirs::data_dir().context("cannot find your user data directory; pass --vault")?;
    Ok(base.join("aikotoba").join("vault.aiko"))
}

fn open(path: &Path) -> Result<Vault> {
    if !path.exists() {
        bail!("no vault at {}; run `aiko init` first", path.display());
    }
    let password = read_secret("Master password: ")?;
    Ok(Vault::unlock(path, &password)?)
}

fn print_generated(label: &str, value: &str) {
    eprintln!("{label}");
    println!("{value}");
}

fn cmd_init(path: &Path, args: InitArgs) -> Result<()> {
    let kdf = KdfParams {
        memory_kib: args.kdf_memory_mib.saturating_mul(1024),
        iterations: args.kdf_iterations,
        parallelism: args.kdf_parallelism,
    };
    if !kdf.meets_minimum() {
        bail!("Argon2id settings are below the OWASP minimum (19 MiB, 2 passes, 1 lane)");
    }
    if path.exists() {
        bail!("a vault already exists at {}", path.display());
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

fn cmd_add(path: &Path, args: AddArgs) -> Result<()> {
    let mut vault = open(path)?;
    let kind: EntryKind = args.kind.into();
    let mut generated = None;
    let secret = match kind {
        EntryKind::Note => None,
        _ if args.generate => {
            let pw = generator::generate_password(&args.gen.options())?;
            generated = Some(pw.clone());
            Some(pw)
        }
        EntryKind::Login => Some(read_new_secret("Password for the entry: ", 1)?),
        EntryKind::Token => Some(read_new_secret("Token: ", 1)?),
        EntryKind::SshKey => Some(read_new_secret("Private key: ", 1)?),
    };
    let notes = if kind == EntryKind::Note || args.notes {
        let n = read_notes()?;
        if n.is_empty() {
            None
        } else {
            Some(n)
        }
    } else {
        None
    };
    let title = args.title.clone();
    let id = vault.add(NewEntry {
        kind,
        title: args.title,
        url: args.url,
        username: args.username,
        secret,
        notes,
        ..Default::default()
    })?;
    vault.save()?;
    eprintln!("Added \"{title}\" ({}).", &id[..8]);
    if let Some(pw) = generated {
        print_generated("Generated password:", &pw);
    }
    Ok(())
}

fn cmd_get(path: &Path, args: GetArgs) -> Result<()> {
    let vault = open(path)?;
    let entry = vault.find(&args.query)?;
    let mut out = io::stdout().lock();
    match args.field {
        Field::Password => match vault.reveal_secret(entry)? {
            Some(s) => writeln!(out, "{}", s.as_str())?,
            None => bail!("\"{}\" has no password", entry.title),
        },
        Field::Username => match &entry.username {
            Some(u) => writeln!(out, "{u}")?,
            None => bail!("\"{}\" has no username", entry.title),
        },
        Field::Url => match &entry.url {
            Some(u) => writeln!(out, "{u}")?,
            None => bail!("\"{}\" has no URL", entry.title),
        },
        Field::Notes => match vault.reveal_notes(entry)? {
            Some(n) => writeln!(out, "{}", n.as_str())?,
            None => bail!("\"{}\" has no notes", entry.title),
        },
        Field::All => {
            writeln!(out, "id:       {}", entry.id)?;
            writeln!(out, "title:    {}", entry.title)?;
            writeln!(out, "kind:     {}", entry.kind.as_str())?;
            if let Some(u) = &entry.url {
                writeln!(out, "url:      {u}")?;
            }
            if let Some(u) = &entry.username {
                writeln!(out, "username: {u}")?;
            }
            if let Some(s) = vault.reveal_secret(entry)? {
                writeln!(out, "secret:   {}", s.as_str())?;
            }
            if let Some(n) = vault.reveal_notes(entry)? {
                writeln!(out, "notes:\n{}", n.as_str())?;
            }
        }
    }
    Ok(())
}

fn cmd_list(path: &Path, query: Option<String>) -> Result<()> {
    let vault = open(path)?;
    let hits = vault.search(query.as_deref().unwrap_or(""));
    if hits.is_empty() {
        eprintln!("No entries.");
        return Ok(());
    }
    let tw = hits
        .iter()
        .map(|e| e.title.chars().count())
        .max()
        .unwrap_or(5)
        .clamp(5, 40);
    let uw = hits
        .iter()
        .map(|e| e.username.as_deref().unwrap_or("").chars().count())
        .max()
        .unwrap_or(8)
        .clamp(8, 32);
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "{:<8}  {:<5}  {:<tw$}  {:<uw$}  URL",
        "ID", "KIND", "TITLE", "USERNAME"
    )?;
    for e in hits {
        writeln!(
            out,
            "{:<8}  {:<5}  {:<tw$}  {:<uw$}  {}",
            &e.id[..8],
            e.kind.as_str(),
            e.title,
            e.username.as_deref().unwrap_or(""),
            e.url.as_deref().unwrap_or("")
        )?;
    }
    Ok(())
}

fn cmd_edit(path: &Path, args: EditArgs) -> Result<()> {
    let mut vault = open(path)?;
    let (id, title) = {
        let e = vault.find(&args.query)?;
        (e.id.clone(), e.title.clone())
    };
    let mut generated = None;
    let secret = if args.generate {
        let pw = generator::generate_password(&args.gen.options())?;
        generated = Some(pw.clone());
        Some(Some(pw))
    } else if args.password {
        Some(Some(read_new_secret("New password: ", 1)?))
    } else {
        None
    };
    let notes = if args.notes {
        let n = read_notes()?;
        Some(if n.is_empty() { None } else { Some(n) })
    } else {
        None
    };
    let changes = EntryUpdate {
        title: args.title,
        url: optional(args.url),
        username: optional(args.username),
        secret,
        notes,
        ..Default::default()
    };
    if changes.title.is_none()
        && changes.url.is_none()
        && changes.username.is_none()
        && changes.secret.is_none()
        && changes.notes.is_none()
    {
        bail!("nothing to change; see `aiko edit --help`");
    }
    vault.update(&id, changes)?;
    vault.save()?;
    eprintln!("Updated \"{title}\".");
    if let Some(pw) = generated {
        print_generated("New generated password:", &pw);
    }
    Ok(())
}

fn cmd_rm(path: &Path, query: String, yes: bool) -> Result<()> {
    let mut vault = open(path)?;
    let (id, label) = {
        let e = vault.find(&query)?;
        (e.id.clone(), e.label())
    };
    if !yes && !confirm(&format!("Delete {label}?"))? {
        eprintln!("Kept it.");
        return Ok(());
    }
    vault.remove(&id)?;
    vault.save()?;
    eprintln!("Deleted {label}. The previous vault file is in the backups folder.");
    Ok(())
}

fn cmd_gen(args: GenArgs) -> Result<()> {
    let opts = args.options();
    let pw = generator::generate_password(&opts)?;
    println!("{}", pw.as_str());
    if io::stderr().is_terminal() {
        eprintln!("about {:.0} bits of entropy", opts.entropy_bits());
    }
    Ok(())
}

fn cmd_passwd(path: &Path) -> Result<()> {
    let mut vault = open(path)?;
    let new = read_new_secret(
        &format!("New master password ({MIN_MASTER_LEN}+ characters): "),
        MIN_MASTER_LEN,
    )?;
    let kdf = vault.password_kdf().unwrap_or_default();
    vault.change_password(&new, kdf)?;
    eprintln!("Master password changed. Your recovery phrase still works.");
    Ok(())
}

fn cmd_recover(path: &Path) -> Result<()> {
    if !path.exists() {
        bail!("no vault at {}", path.display());
    }
    let phrase = read_secret("Recovery phrase (24 words): ")?;
    let mut vault = Vault::unlock_with_recovery(path, &phrase)?;
    eprintln!("Recovery phrase accepted.");
    let new = read_new_secret(
        &format!("New master password ({MIN_MASTER_LEN}+ characters): "),
        MIN_MASTER_LEN,
    )?;
    let kdf = vault.password_kdf().unwrap_or_default();
    vault.change_password(&new, kdf)?;
    eprintln!("Master password reset.");
    Ok(())
}

fn run(cli: Cli) -> Result<()> {
    let path = match cli.vault {
        Some(p) => p,
        None => default_vault_path()?,
    };
    match cli.command {
        Command::Init(a) => cmd_init(&path, a),
        Command::Add(a) => cmd_add(&path, a),
        Command::Get(a) => cmd_get(&path, a),
        Command::List { query } => cmd_list(&path, query),
        Command::Edit(a) => cmd_edit(&path, a),
        Command::Rm { query, yes } => cmd_rm(&path, query, yes),
        Command::Gen(a) => cmd_gen(a),
        Command::Passwd => cmd_passwd(&path),
        Command::Recover => cmd_recover(&path),
        Command::Where => {
            println!("{}", path.display());
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aiko: {e:#}");
            ExitCode::FAILURE
        }
    }
}
