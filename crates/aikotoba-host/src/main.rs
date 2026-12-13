//! `aikotoba-host`: Chrome starts this program when the aikotoba extension connects, and
//! talks to it over stdin and stdout (native messaging: a 32-bit length in native byte
//! order, then that many bytes of JSON).
//!
//! Each message from the extension is `{"client_id": ..., "token": ..., "request": {...}}`
//! and is passed to the agent as a browser request, which can only do what a paired
//! browser may (find, fill and save logins for a page, generate a password). The host holds
//! no secrets and keeps nothing.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use aikotoba_agent::protocol::{BrowserRequest, ErrorCode, Reply, Request, Secret};
use aikotoba_agent::{paths, Client};
use serde::Deserialize;

/// Chrome refuses messages from a host larger than 1 MiB.
const MAX_OUT: usize = 1 << 20;
/// Largest message we accept from the extension.
const MAX_IN: usize = 1 << 20;

#[derive(Deserialize)]
struct Message {
    client_id: String,
    #[serde(default)]
    token: Option<Secret>,
    request: BrowserRequest,
}

fn socket() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AIKOTOBA_SOCKET").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let vault = match std::env::var_os("AIKOTOBA_VAULT").filter(|p| !p.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => paths::default_vault()?,
    };
    Some(paths::socket_for(&vault))
}

fn read_message(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_IN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_message(out: &mut impl Write, reply: &Reply) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(reply).map_err(io::Error::other)?;
    if bytes.len() > MAX_OUT {
        bytes = serde_json::to_vec(&Reply::error(ErrorCode::Internal, "reply too large")).map_err(io::Error::other)?;
    }
    out.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    out.write_all(&bytes)?;
    out.flush()?;
    // Best effort: don't leave a filled password in this buffer.
    for b in bytes.iter_mut() {
        *b = 0;
    }
    Ok(())
}

struct Host {
    client: Option<Client>,
}

impl Host {
    fn answer(&mut self, raw: &[u8]) -> Reply {
        let msg: Message = match serde_json::from_slice(raw) {
            Ok(m) => m,
            Err(e) => return Reply::error(ErrorCode::Invalid, format!("bad message: {e}")),
        };
        if msg.client_id.is_empty() || msg.client_id.len() > 128 {
            return Reply::error(ErrorCode::Invalid, "bad client id");
        }
        let request = Request::Browser { client_id: msg.client_id, token: msg.token, request: msg.request };
        // One retry: the agent may have restarted since the last message.
        let line = match serde_json::to_vec(&request) {
            Ok(l) => l,
            Err(e) => return Reply::error(ErrorCode::Internal, e.to_string()),
        };
        for _ in 0..2 {
            if self.client.is_none() {
                let Some(path) = socket() else {
                    return Reply::error(ErrorCode::Unavailable, "cannot find the aikotoba folder");
                };
                match Client::connect(&path) {
                    Ok(c) => self.client = Some(c),
                    Err(_) => {
                        return Reply::error(
                            ErrorCode::Unavailable,
                            "aikotoba is not running. Open the aikotoba app (or run `aiko unlock`).",
                        )
                    }
                }
            }
            let req: Request = serde_json::from_slice(&line).expect("round trip");
            match self.client.as_mut().map(|c| c.call(&req)) {
                Some(Ok(reply)) => return reply,
                _ => self.client = None,
            }
        }
        Reply::error(ErrorCode::Unavailable, "lost the connection to aikotoba")
    }
}

fn main() {
    aikotoba_agent::server::disable_core_dumps();
    // Chrome passes the caller's origin first. Refuse anything but the aikotoba extension.
    let origin = std::env::args().nth(1).unwrap_or_default();
    if !paths::extension_origin_allowed(&origin) {
        eprintln!("aikotoba-host is started by Chrome for the aikotoba extension; it is not meant to be run by hand.");
        std::process::exit(2);
    }
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    let mut host = Host { client: None };
    loop {
        match read_message(&mut input) {
            Ok(Some(raw)) => {
                let reply = host.answer(&raw);
                if write_message(&mut out, &reply).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                let _ = write_message(&mut out, &Reply::error(ErrorCode::Invalid, e.to_string()));
                break;
            }
        }
    }
}
