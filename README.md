# aikotoba

A small, local password vault written in Rust. It keeps passwords, API tokens
and notes in one encrypted file on your computer. Nothing is sent over the
network.

This is milestone 1: the `aiko` command-line vault. Google Password Manager
import, clipboard copy, the menu-bar app and Chrome autofill come in later
milestones (see the design doc, "aikotoba: design and build plan").

## Build and install

You need Rust 1.89 or newer (`rustup update`).

```sh
cargo install --path crates/aikotoba-cli   # puts `aiko` in ~/.cargo/bin
cargo test                                 # run the test suite
```

## Use

```sh
aiko init                         # create the vault and show your 24-word recovery phrase
aiko add GitHub --url https://github.com -u vu        # prompts for the password
aiko add "AWS prod" --generate --length 32            # makes a strong password and prints it once
aiko add "OpenAI key" --kind token --notes            # store an API token with notes
aiko add "Wifi" --kind note                           # a secure note
aiko list                         # all entries (no secrets shown)
aiko list git                     # search titles, URLs and usernames
aiko get github                   # print the password to stdout
aiko get github --field username  # or url, notes, all
aiko edit github --generate       # rotate to a new generated password
aiko rm github                    # asks first; --yes to skip the question
aiko gen --length 24 --no-symbols # just generate a password
aiko passwd                       # change the master password
aiko recover                      # use the recovery phrase to set a new master password
aiko where                        # show where the vault file lives
```

Entries can be named by title, any search word that matches one entry, or the
first few characters of the id that `aiko list` shows.

The vault lives at `~/Library/Application Support/aikotoba/vault.aiko` on a Mac
(`~/.local/share/aikotoba/vault.aiko` on Linux). Use `--vault PATH` or the
`AIKOTOBA_VAULT` environment variable to pick another file. Every save keeps the
previous file in a `backups/` folder beside the vault (the last 20).

Passwords are read from the terminal without echo. When stdin is not a terminal,
each prompt reads one line from stdin, which is how the tests drive it. Avoid
piping your real master password from a shell history or file.

## Security design

- **Key derivation:** your master password goes through Argon2id (256 MiB, 3
  passes, 4 lanes by default; `aiko init` refuses anything below the OWASP
  minimum of 19 MiB and 2 passes). Unlocking takes well under a second.
- **Key slots:** the vault is encrypted with a random 256-bit key. That key is
  wrapped twice: once by the password-derived key and once by the 256-bit
  recovery key behind your 24-word BIP39 phrase. Changing the master password
  only re-wraps the key.
- **Encryption:** XChaCha20-Poly1305 with a fresh random 192-bit nonce on every
  save. The file header (magic, version, key slots) is authenticated as
  associated data, and the body is raw nonce plus ciphertext, so changing any
  single byte of the file makes it refuse to open (there is a test that flips
  every byte).
- **Secrets stay sealed in memory:** each password and note is sealed again on
  its own inside the vault, so `list` and searches never decrypt secrets. Only
  `get` and `edit` open the one field they need. Keys and revealed secrets live
  in buffers that are wiped when dropped (`zeroize`).
- **Safe saves:** write to a temporary file, fsync, rename over the old file,
  fsync the folder. The vault and its folder are private to your user (0600 and
  0700). A lock file stops two `aiko` processes from writing at once.
- **Password generator:** uses the operating system's random source with
  rejection sampling (no modulo bias). The default is 20 characters from
  letters, digits and symbols, about 130 bits, with every chosen character class
  guaranteed.

Not done yet: memory locking (mlock) and turning off core dumps, KDF
calibration to your Mac's speed, and clipboard copy with auto-clear.

## Layout

```
crates/aikotoba-core   the vault library: crypto, file format, entries, generator
crates/aikotoba-cli    the `aiko` command
```

## File format (v1)

```
"AIKOTOBA" | version u16 LE | header length u32 LE | header (CBOR: key slots)
           | body nonce (24 bytes) | body ciphertext + 16-byte tag
```

The body decrypts to a CBOR list of entries whose secret and notes fields are
each sealed separately with the associated data
`aikotoba/v1/entry/{id}/{field}`.
