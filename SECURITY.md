# aikotoba security model

aikotoba keeps every secret in one encrypted file on your computer. It has no
network code, no account and no sync. This page says what it protects against,
what it does not, and how each part is built.

## What it protects against

1. **Someone who gets a copy of the vault file** (a stolen disk, a backup, a
   synced folder). They need your master password or your 24-word recovery
   phrase. Argon2id at 256 MiB makes guessing slow, and any change to the file
   makes it refuse to open.
2. **A website that tries to get a password for another site.** Autofill only
   offers logins whose saved address matches the page by registrable domain
   (using the public suffix list), never by a word in the title. A look-alike
   domain gets nothing, a different port gets nothing, each frame is matched by
   its own address, and nothing is filled until you pick a login.
3. **Another program on the same Mac talking to the browser bridge.** A browser
   has to be paired first: the extension shows a 6-digit code, and you approve
   that code in the app or with `aiko browser approve`. The browser host only
   answers the aikotoba extension's exact id (or ids you add with
   `aiko browser install-host --extension-id`). The extension then holds
   a random 32-byte token; the vault stores only its SHA-256. Requests without a
   valid token get no secrets, and while the vault is locked the bridge says
   nothing about which browsers are paired.
4. **Another user account on the same Mac.** The vault, its folder and the agent
   socket are private to your user (0600 and 0700), and the agent checks the
   peer's user id on every connection.
5. **Secrets left lying around.** The vault locks itself after 10 minutes idle,
   and, while the menu-bar app runs, when the Mac sleeps or the screen locks
   (each can be changed). Anything
   copied to the clipboard is cleared after 30 seconds if it is still there.
   Core dumps are turned off, the vault key is locked in RAM (mlock) so it is
   not written to swap, and keys and revealed secrets are wiped when dropped.
   SSH signing does not count as use, so a busy SSH session does not keep the
   vault open.

## What it does not protect against

- **Malware running as your user.** A program with your user's rights can read
  the agent socket, read the screen, log keystrokes or attach a debugger. No
  local password manager can stop that, and aikotoba does not try.
- **A weak master password.** Argon2id slows guessing; it cannot save
  `password123`. `aiko init` asks for at least 12 characters.
- **Losing both the master password and the recovery phrase.** There is no
  back door. Keep the phrase on paper somewhere safe.
- **A compromised browser or extension store.** The extension is loaded
  unpacked from this repository; review changes before you reload it.
- **A stolen disk plus your macOS login password, once Touch ID is on.** The
  Touch ID key sits in the login Keychain, which is a file protected by your
  macOS login password. Someone with both could read that key and open the
  device slot without your master password. To keep this short-lived, the key
  is replaced every time you type the master password and deleted from the
  Keychain once 14 days pass without it. If that trade-off is not right for
  you, leave Touch ID off (`aiko touch-id off`). A signed build could keep the
  key in the Secure Enclave-backed data protection Keychain instead; that is
  the planned fix.
- **Unsigned builds.** Builds you make yourself are not code-signed, so macOS
  Keychain asks before it lets them read the Touch ID key, and Gatekeeper may
  ask before the app first opens.

## How it is built

| Part | Design |
|---|---|
| Key derivation | Argon2id, 256 MiB, 3 passes, 4 lanes by default (`aiko init --calibrate` tunes it). Settings below OWASP's minimum are refused at init, and settings above 4 GiB, 32 passes or 64 lanes are refused when a file is opened, so a tampered header cannot hang the agent |
| Vault key | Random 256 bits, held in key slots: master password (Argon2id), recovery phrase (BIP39, 256 bits), and a device slot for Touch ID |
| Encryption | XChaCha20-Poly1305, fresh 192-bit nonce on every save; the file header is authenticated |
| Fields | Each password, note, TOTP secret and attachment is sealed again on its own, bound to its entry and field name, so lists and searches never decrypt secrets |
| Saving | Temporary file, fsync, rename, fsync of the folder; the last 20 versions kept in `backups/` |
| Touch ID | A random device key in the login Keychain, released only after Touch ID (LocalAuthentication). Touch ID works only if you typed the master password in the last 14 days and since the agent started. Every password unlock replaces the device key, and after 14 days the Keychain copy is deleted |
| Agent | One process holds the unlocked vault; the CLI, the app, the browser host and the SSH agent talk to it over a Unix socket next to the vault |
| Browser bridge | Chrome native messaging (`com.aikotoba.host`), allowed only for the aikotoba extension's id, and the host checks the caller's origin exactly; each message is size-limited |
| SSH agent | Ed25519 and ECDSA (P-256, P-384) keys from the vault, served on `ssh-agent.sock` while the vault is unlocked. RSA keys are refused because the Rust RSA crate has an open timing advisory |
| Generator | The OS random source with rejection sampling; site rules (Apple's `passwordrules` format) for sites with odd requirements |
| KeePass export | KDBX 4 with Argon2id and its own password, written to a new file that only you can read |

## Testing

- `cargo test` runs the unit, integration and random-input tests. One test
  flips every byte of a vault file and checks that it refuses to open.
- `cd extension && node --test test/` and `cd crates/aikotoba-app/ui && node --test test/`
  test the extension and the app screens.
- `fuzz/` has libFuzzer targets for the vault file parser, the Google CSV
  parser, site rules and agent requests (nightly Rust and cargo-fuzz).
- `cargo audit` and `cargo deny check` check the dependencies against the
  RustSec advisory database and the licence and source rules in `deny.toml`.

## Reporting a problem

This is a personal project. If you find a security problem, write it down with
steps to reproduce and keep it out of public issue trackers until it is fixed.
