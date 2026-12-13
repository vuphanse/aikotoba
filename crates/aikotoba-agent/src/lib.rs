//! The aikotoba agent keeps one vault unlocked for a while, so the `aiko` CLI, the menu-bar
//! app, the browser extension and `ssh` can use it without asking for the master password
//! every time. It locks itself after a period of no use.
//!
//! - [`protocol`]: the JSON messages.
//! - [`service::Service`]: state and request handling.
//! - [`server::Agent`]: the owner-only Unix socket (plus an SSH agent socket).
//! - [`client::Client`]: for the CLI and the browser's native host.

pub mod client;
pub mod clipboard;
pub mod device;
pub mod paths;
pub mod protocol;
pub mod server;
pub mod service;
pub mod ssh;
pub mod totp;
#[cfg(target_os = "macos")]
pub mod touchid;

pub use client::Client;
pub use protocol::{Reply, Request, Secret};
pub use server::Agent;
pub use service::{Service, ServiceOptions};
