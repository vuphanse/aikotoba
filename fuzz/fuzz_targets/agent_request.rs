#![no_main]
use libfuzzer_sys::fuzz_target;

// Requests arrive as JSON lines over the agent socket; decoding must never panic.
fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<aikotoba_agent::protocol::Request>(data);
});
