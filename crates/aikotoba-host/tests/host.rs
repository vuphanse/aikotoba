//! Runs the native host binary the way Chrome does, against an in-process agent.

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

use aikotoba_agent::clipboard::MemoryClipboard;
use aikotoba_agent::device::NoDeviceKeys;
use aikotoba_agent::protocol::*;
use aikotoba_agent::{Agent, Service, ServiceOptions};
use aikotoba_core::{KdfParams, Vault};
use serde_json::{json, Value};

const FAST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };
const MASTER: &str = "master-password-1";
const CID: &str = "c1a2b3c4-d5e6f7a8b9c0";
const ORIGIN: &str = "chrome-extension://pfejnincklckmdnippbcoeccbepgaifh/";

fn host(socket: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_aikotoba-host"))
        .arg(ORIGIN)
        .env("AIKOTOBA_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

fn send(child: &mut Child, msg: &Value) -> Value {
    let bytes = serde_json::to_vec(msg).unwrap();
    let stdin = child.stdin.as_mut().unwrap();
    stdin.write_all(&(bytes.len() as u32).to_ne_bytes()).unwrap();
    stdin.write_all(&bytes).unwrap();
    stdin.flush().unwrap();
    let out = child.stdout.as_mut().unwrap();
    let mut len = [0u8; 4];
    out.read_exact(&mut len).unwrap();
    let mut buf = vec![0u8; u32::from_ne_bytes(len) as usize];
    out.read_exact(&mut buf).unwrap();
    serde_json::from_slice(&buf).unwrap()
}

#[test]
fn pairs_matches_and_fills_through_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.aiko");
    Vault::create(&vault, MASTER, FAST).unwrap();
    let socket = dir.path().join("agent.sock");

    // No agent yet: a clear error, not a crash.
    let mut h = host(&socket);
    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "hello"}}));
    assert_eq!(r["type"], "error");
    assert_eq!(r["code"], "unavailable");

    let service = Service::new(
        &vault,
        ServiceOptions { clipboard: Box::new(MemoryClipboard::default()), device: Box::new(NoDeviceKeys), allow_shutdown: true },
    );
    let agent = Agent::start(service, &socket, None).unwrap();
    {
        let mut s = agent.service.lock().unwrap();
        s.handle(Request::Unlock { password: Secret::new(MASTER) });
        s.handle(Request::Add {
            entry: EntryInput {
                title: "GitHub".into(),
                url: Some("https://github.com/login".into()),
                username: Some("vu".into()),
                secret: Some(Secret::new("gh-password")),
                ..Default::default()
            },
        });
    }

    // The same host process reconnects once the agent is up.
    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "hello"}}));
    assert_eq!(r["type"], "hello", "{r}");
    assert_eq!(r["locked"], false);
    assert_eq!(r["paired"], false);

    // Unpaired: no access to logins.
    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "matches", "url": "https://github.com/"}}));
    assert_eq!(r["code"], "not_paired");

    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "pair", "name": "Chrome on vpmac"}}));
    let code = r["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 6);
    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "pair_status"}}));
    assert_eq!(r["status"], "pending");
    agent.service.lock().unwrap().handle(Request::PairApprove { code });
    let r = send(&mut h, &json!({"client_id": CID, "request": {"op": "pair_status"}}));
    assert_eq!(r["status"], "approved");
    let token = r["token"].as_str().unwrap().to_owned();

    let r = send(&mut h, &json!({"client_id": CID, "token": token, "request": {"op": "matches", "url": "https://github.com/settings"}}));
    let logins = r["logins"].as_array().unwrap();
    assert_eq!(logins.len(), 1);
    let id = logins[0]["id"].as_str().unwrap().to_owned();
    // Fill only for the right site.
    let r = send(&mut h, &json!({"client_id": CID, "token": token, "request": {"op": "fill", "id": id, "url": "https://evil.example/"}}));
    assert_eq!(r["code"], "forbidden");
    let r = send(&mut h, &json!({"client_id": CID, "token": token, "request": {"op": "fill", "id": id, "url": "https://github.com/login"}}));
    assert_eq!(r["password"], "gh-password");
    assert_eq!(r["username"], "vu");
    // A wrong token is refused.
    let r = send(&mut h, &json!({"client_id": CID, "token": "nope", "request": {"op": "matches", "url": "https://github.com/"}}));
    assert_eq!(r["code"], "not_paired");
    // Full-access requests can't be smuggled through the host.
    let r = send(&mut h, &json!({"client_id": CID, "token": token, "request": {"op": "list"}}));
    assert_eq!(r["code"], "invalid");

    drop(h.stdin.take());
    assert!(h.wait().unwrap().success());
    agent.stop();
}

#[test]
fn refuses_to_run_without_an_extension_origin() {
    let status = Command::new(env!("CARGO_BIN_EXE_aikotoba-host")).arg("https://example.com").stdin(Stdio::null()).status().unwrap();
    assert!(!status.success());
}

#[test]
fn refuses_other_extensions() {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_aikotoba-host"))
        .arg("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")
        .env("HOME", std::env::temp_dir().join("aikotoba-no-home"))
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));
}
