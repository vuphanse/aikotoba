# aikotoba

A small, local password manager written in Rust. It keeps passwords, API
tokens, SSH keys, TOTP codes and notes in one encrypted file on your Mac.
Nothing is sent over the network.

- **`aiko`**: the command line.
- **aikotoba.app**: a menu-bar app with quick search (⌘⇧Space), Touch ID
  unlock, browser pairing and settings.
- **Chrome extension**: autofill on login forms, strong passwords on signup
  forms, and an offer to save what you type.
- **Built-in SSH agent**: `ssh` and `git` use keys from the vault while it is
  unlocked.

See [SECURITY.md](SECURITY.md) for what it protects against and how.

## Build

You need Rust 1.89 or newer (`rustup update`) and the Xcode command line tools
(`xcode-select --install`).

```sh
cargo build --release
cargo install --path crates/aikotoba-cli    # aiko, into ~/.cargo/bin
cargo install --path crates/aikotoba-host   # aikotoba-host, the Chrome bridge, next to aiko
```

The menu-bar app can run straight from the build:

```sh
cargo run --release -p aikotoba-app
```

or as a proper `.app` in your Applications folder:

```sh
cargo install tauri-cli --version "^2" --locked
cd crates/aikotoba-app && cargo tauri build
cp -R ../../target/release/bundle/macos/aikotoba.app /Applications/
```

## Try every feature

1. **Create the vault.** Run `aiko init`, or open the app, which asks for a
   master password on first run. Write down the 24-word recovery phrase.
2. **Import from Google.** In Google Password Manager, open Settings and choose
   **Export passwords**. Then:
   ```sh
   aiko import google ~/Downloads/"Google Passwords.csv" --dry-run   # see what would happen
   aiko import google ~/Downloads/"Google Passwords.csv" --delete-file
   aiko audit                                                       # reused and weak passwords
   ```
   The app's settings screen can import the same file.
3. **Use the menu-bar app.** Start it, press ⌘⇧Space, type part of a name,
   press Return to copy the password (the clipboard clears after 30 seconds),
   ⇧Return for the username, ⌘T for a 2FA code, → for details.
4. **Turn on Touch ID.** `aiko touch-id on` (unlock with the password first).
   Lock with `aiko lock`, then unlock from the app or with `aiko unlock` and
   Touch ID. macOS asks once to let the unsigned build use its Keychain item.
   Turning it on means your macOS login password also guards the Touch ID
   key; SECURITY.md explains the trade-off.
5. **Autofill in Chrome.**
   - Open `chrome://extensions`, turn on **Developer mode**, choose **Load
     unpacked** and pick the `extension` folder. Its id should be
     `pfejnincklckmdnippbcoeccbepgaifh`.
   - Run `aiko browser install-host` once.
   - Click the aikotoba icon in Chrome and choose **Pair this browser**.
     Approve the same 6-digit code in the app (it opens by itself) or with
     `aiko browser approve CODE`.
   - On a login page, click the key icon in the username or password field.
     On a signup page, it offers a strong password that fits the site's rules.
6. **Passwords and tokens from the command line.**
   ```sh
   aiko add GitHub --url https://github.com -u vu -g      # generate one that fits the site
   aiko gen --passphrase                                  # or --pin 6, or --rules "minlength: 8; required: digit"
   aiko copy github                                       # to the clipboard
   aiko run -e OPENAI_API_KEY="OpenAI key" -- python app.py
   aiko add AWS -u root --totp && aiko totp aws           # 2FA codes
   aiko attach add aws ~/recovery-codes.txt               # small files
   ```
7. **SSH keys.**
   ```sh
   aiko ssh add ~/.ssh/id_ed25519
   eval "$(aiko ssh env)"          # or add the printed line to ~/.zshrc
   ssh-add -l && ssh -T git@github.com
   ```
8. **Export to KeePass.** `aiko export kdbx ~/Desktop/backup.kdbx` writes a
   file that KeePassXC opens with the password you choose. Delete it when you
   are done.
9. **Settings.** `aiko settings --auto-lock 5 --clipboard 20`, or the app's
   settings screen: auto-lock, clipboard timeout, the shortcut, and locking
   when the Mac sleeps or the screen locks.

## Command reference

```sh
aiko init [--calibrate 1000]     # create the vault; --calibrate tunes Argon2 to about 1 s on this Mac
aiko unlock | lock | status      # the background agent holds the unlocked vault
aiko list [QUERY] | get QUERY [-f username|url|notes|totp|all] | edit QUERY | rm QUERY
aiko passwd | recover | where
aiko browser list | approve CODE | deny CODE | remove ID | install-host
aiko agent [start|stop]
```

Entries can be named by title, any search word that matches one entry, or the
first characters of the id that `aiko list` shows.

The vault lives at `~/Library/Application Support/aikotoba/vault.aiko`
(`~/.local/share/aikotoba/vault.aiko` on Linux). Use `--vault PATH` or
`AIKOTOBA_VAULT` for another file. Every save keeps the previous version in
`backups/` beside the vault (the last 20).

## Develop

```sh
cargo test                                         # Rust tests
cargo clippy --workspace --all-targets -- -D warnings
(cd extension && node --test test/)                # extension
(cd crates/aikotoba-app/ui && node --test test/)   # app screens
cargo audit && cargo deny check                    # dependency checks
```

`fuzz/` holds libFuzzer targets; see its README.

| Crate | What it is |
|---|---|
| `aikotoba-core` | Vault format, encryption, search, generator, import and export |
| `aikotoba-agent` | The service that holds the unlocked vault, its socket protocol, the SSH agent, Touch ID and the clipboard |
| `aikotoba-cli` | `aiko` |
| `aikotoba-host` | Chrome native messaging host |
| `aikotoba-app` | Tauri menu-bar app (screens in `ui/`) |
