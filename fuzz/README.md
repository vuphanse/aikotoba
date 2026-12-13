# Fuzz targets

libFuzzer targets for the parsers that read untrusted input. They need nightly Rust and
cargo-fuzz:

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run vault_file      # the vault file framing
cargo +nightly fuzz run google_csv      # a Google Password Manager export
cargo +nightly fuzz run site_rules      # site password rules and page addresses
cargo +nightly fuzz run agent_request   # JSON requests to the agent socket
```

The same functions also have quick random-input tests that run on stable Rust with
`cargo test` (crates/aikotoba-core/tests/robustness.rs).
