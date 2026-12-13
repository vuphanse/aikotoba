//! The agent's Unix socket: JSON lines, owner-only, one thread per client.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::protocol::{ErrorCode, Reply, Request, MAX_LINE};
use crate::service::Service;

/// Stop this process from writing a core dump, which could hold the vault key.
pub fn disable_core_dumps() {
    let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit only reads the struct we pass.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: PR_SET_DUMPABLE with 0 takes no pointers. It also stops other processes of
    // this user from attaching a debugger (ptrace) to read our memory.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// The user id of the process on the other end of a Unix socket.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let fd = stream.as_raw_fd();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred and len are valid for writes of the sizes given.
        let rc = unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(cred.uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: uid and gid are valid for writes.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

fn my_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn private_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    } else {
        // This folder is aikotoba's own, so close it to others even if it existed.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Bind a socket only this user can use. Fails with `AddrInUse` if something answers on it.
pub fn bind_private(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("an agent is already running at {}", path.display())));
        }
        fs::remove_file(path)?;
    }
    // Create the socket with no access for others from the start.
    // SAFETY: umask has no preconditions; restored right after bind.
    let old = unsafe { libc::umask(0o177) };
    let bound = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let listener = bound?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Read one line of at most [`MAX_LINE`] bytes. `None` at end of input.
pub fn read_line(reader: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let mut buf = Vec::new();
    let n = reader.take(MAX_LINE as u64 + 1).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_LINE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    Ok(Some(buf))
}

fn serve_client(service: Arc<Mutex<Service>>, stream: UnixStream, stop: Arc<AtomicBool>) -> io::Result<()> {
    if peer_uid(&stream)? != my_uid() {
        return Ok(()); // Not ours: hang up without a word.
    }
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    while let Some(line) = read_line(&mut reader)? {
        let reply = match serde_json::from_slice::<Request>(&line) {
            Ok(req) => {
                let mut s = service.lock().map_err(|_| io::Error::other("agent state poisoned"))?;
                let r = s.handle(req);
                if s.shutdown_requested() {
                    stop.store(true, Ordering::SeqCst);
                }
                r
            }
            Err(e) => Reply::error(ErrorCode::Invalid, format!("bad request: {e}")),
        };
        let mut out = serde_json::to_vec(&reply)?;
        out.push(b'\n');
        writer.write_all(&out)?;
        // Wipe the serialized reply, which may hold a secret.
        zeroize::Zeroize::zeroize(&mut out);
        zeroize::Zeroize::zeroize(&mut { line });
    }
    Ok(())
}

/// A running agent. Dropping it does not stop it; call [`Agent::stop`].
pub struct Agent {
    pub service: Arc<Mutex<Service>>,
    stop: Arc<AtomicBool>,
    socket: PathBuf,
    ssh_socket: Option<PathBuf>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Agent {
    /// Listen on `socket` (and `ssh_socket` for SSH, if given) and run the timers.
    pub fn start(service: Service, socket: &Path, ssh_socket: Option<&Path>) -> io::Result<Agent> {
        let listener = bind_private(socket)?;
        listener.set_nonblocking(true)?;
        let ssh_listener = match ssh_socket {
            Some(p) => match bind_private(p) {
                Ok(l) => {
                    l.set_nonblocking(true)?;
                    Some(l)
                }
                Err(_) => None, // SSH is optional; another agent may own it.
            },
            None => None,
        };
        let service = Arc::new(Mutex::new(service));
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();

        {
            let (service, stop) = (service.clone(), stop.clone());
            threads.push(thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if let Ok(mut s) = service.lock() {
                        s.tick();
                    }
                    thread::sleep(Duration::from_millis(500));
                }
            }));
        }
        {
            let (service, stop) = (service.clone(), stop.clone());
            threads.push(thread::spawn(move || accept_loop(listener, stop, move |stream, stop| {
                let service = service.clone();
                thread::spawn(move || {
                    let _ = serve_client(service, stream, stop);
                });
            })));
        }
        let ssh_path = if let Some(l) = ssh_listener {
            let (service, stop) = (service.clone(), stop.clone());
            threads.push(thread::spawn(move || accept_loop(l, stop, move |stream, _| {
                if peer_uid(&stream).ok() != Some(my_uid()) {
                    return;
                }
                let service = service.clone();
                thread::spawn(move || {
                    let _ = crate::ssh::serve_connection(service, stream);
                });
            })));
            ssh_socket.map(Path::to_path_buf)
        } else {
            None
        };
        Ok(Agent { service, stop, socket: socket.to_path_buf(), ssh_socket: ssh_path, threads })
    }

    pub fn ssh_socket(&self) -> Option<&Path> {
        self.ssh_socket.as_deref()
    }

    /// Whether a client asked the agent to stop.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Block until a client sends `shutdown`, then clean up.
    pub fn wait(self) {
        while !self.stopping() {
            thread::sleep(Duration::from_millis(100));
        }
        self.stop();
    }

    /// Lock the vault, close the sockets and wait for the listener threads.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(mut s) = self.service.lock() {
            s.lock();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        let _ = fs::remove_file(&self.socket);
        if let Some(p) = &self.ssh_socket {
            let _ = fs::remove_file(p);
        }
    }
}

fn accept_loop(listener: UnixListener, stop: Arc<AtomicBool>, mut on_client: impl FnMut(UnixStream, Arc<AtomicBool>)) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if stream.set_nonblocking(false).is_ok() {
                    on_client(stream, stop.clone());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(_) => thread::sleep(Duration::from_millis(200)),
        }
    }
}
