//! Talking to a running agent.

use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::protocol::{Reply, Request};
use crate::server::read_line;

pub struct Client {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Client {
    pub fn connect(socket: &Path) -> io::Result<Client> {
        let stream = UnixStream::connect(socket)?;
        // Unlocking runs Argon2id, which can take a few seconds on slow machines; a Touch ID
        // prompt waits for the user.
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        Ok(Client { writer: stream.try_clone()?, reader: BufReader::new(stream) })
    }

    pub fn call(&mut self, request: &Request) -> io::Result<Reply> {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        let sent = self.writer.write_all(&line);
        zeroize::Zeroize::zeroize(&mut line);
        sent?;
        let mut reply = read_line(&mut self.reader)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the agent closed the connection"))?;
        let parsed = serde_json::from_slice(&reply).map_err(io::Error::other);
        zeroize::Zeroize::zeroize(&mut reply);
        parsed
    }
}

/// Whether an agent answers on this socket.
pub fn is_running(socket: &Path) -> bool {
    UnixStream::connect(socket).is_ok()
}
