//! The local connection between `akv` and the app: one request and one reply, each a 4-byte length and JSON.
//!
//! Files go in pieces, each with its length in front, and end with an empty one. A file to send goes after a first reply
//! that says the app is ready for it, and one to receive goes after the reply.

use std::{
    cell::RefCell,
    io::{Error as IoError, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
    path::Path,
    sync::Arc,
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};

use crate::{
    Error, Result, bail,
    hub::{Hub, Line, Stays},
    peer::{Peer, Verifier},
    proto::{Call, Reply},
};

const LARGEST_MESSAGE: usize = 40 * 1024 * 1024;
const PIECE: usize = 256 * 1024;
/// How often to look if what the other side waits for is over.
const LOOK_EVERY: Duration = Duration::from_millis(500);
/// Instead of a length: something went wrong, and what it was comes next.
const BROKEN: u32 = u32::MAX;

#[cfg(unix)]
pub type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type Stream = interprocess::os::windows::named_pipe::DuplexPipeStream<interprocess::os::windows::named_pipe::pipe_mode::Bytes>;

fn lost(_: std::io::Error) -> Error {
    Error("Lost the connection to Agent Key Vault.".into())
}

pub fn write<T: Serialize>(mut stream: &Stream, message: &T) -> Result<()> {
    let body = serde_json::to_vec(message).expect("plain data");
    // No flush: on Windows it waits until the other side has read everything, and both could wait forever.
    stream.write_all(&(body.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(&body)).map_err(lost)
}

pub fn read<T: DeserializeOwned>(mut stream: &Stream) -> Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).map_err(lost)?;
    let length = u32::from_be_bytes(length) as usize;
    if length > LARGEST_MESSAGE {
        bail!("The message is too large.");
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).map_err(lost)?;
    serde_json::from_slice(&body).map_err(|e| Error(format!("The app and akv don't understand each other. Are they the same version? ({e})")))
}

/// Sends a whole file, or anything else that can be read, in pieces.
pub fn send(mut stream: &Stream, from: &mut dyn Read) -> Result<()> {
    let mut piece = vec![0; PIECE];
    loop {
        let (count, error) = match from.read(&mut piece) {
            Ok(count) => (count, None),
            Err(error) => (0, Some(error.to_string())),
        };
        if let Some(text) = error {
            let all = [&BROKEN.to_be_bytes(), &(text.len() as u32).to_be_bytes(), text.as_bytes()].concat();
            return stream.write_all(&all).map_err(lost);
        }
        stream.write_all(&(count as u32).to_be_bytes()).and_then(|_| stream.write_all(&piece[..count])).map_err(lost)?;
        if count == 0 {
            return Ok(());
        }
    }
}

/// What the other side sends with [`send`].
pub fn receive(stream: &Stream) -> impl Read + '_ {
    Pieces { from: stream, left: 0, is_over: false }
}

struct Pieces<'a> {
    from: &'a Stream,
    left: usize,
    is_over: bool,
}

impl Pieces<'_> {
    fn number(&mut self) -> std::io::Result<u32> {
        let mut number = [0; 4];
        self.from.read_exact(&mut number)?;
        Ok(u32::from_be_bytes(number))
    }

    fn next(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            match self.number()? {
                0 => {
                    self.is_over = true;
                    return Ok(0);
                }
                BROKEN => {
                    let mut text = vec![0; (self.number()? as usize).min(PIECE)];
                    self.from.read_exact(&mut text)?;
                    self.is_over = true;
                    return Err(IoError::other(String::from_utf8_lossy(&text).into_owned()));
                }
                length => self.left = length as usize,
            }
        }
        let most = buffer.len().min(self.left);
        let count = self.from.read(&mut buffer[..most])?;
        if count == 0 && most > 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.left -= count;
        Ok(count)
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.is_over || buffer.is_empty() {
            return Ok(0);
        }
        self.next(buffer).inspect_err(|error| self.is_over |= error.kind() != ErrorKind::Interrupted)
    }
}

impl Drop for Pieces<'_> {
    /// Whoever sends it only listens again after the last piece.
    fn drop(&mut self) {
        let _ = std::io::copy(self, &mut std::io::sink());
    }
}

/// A connection that can be passed on to another one.
pub trait Side: Read + Write + Send + Sized + 'static {
    fn again(&self) -> std::io::Result<Self>;
    fn shut(&self, how: Shutdown);
}

macro_rules! side {
    ($kind:ty) => {
        impl Side for $kind {
            fn again(&self) -> std::io::Result<Self> {
                self.try_clone()
            }

            fn shut(&self, how: Shutdown) {
                let _ = self.shutdown(how);
            }
        }
    };
}

side!(TcpStream);
#[cfg(unix)]
side!(Stream);

/// Takes what each one says to the other, until both have said it all.
pub fn join(one: impl Side, other: impl Side) -> Option<()> {
    let (back_from, back_to) = (other.again().ok()?, one.again().ok()?);
    let back = std::thread::spawn(move || pass(back_from, back_to));
    pass(one, other);
    back.join().ok()
}

/// Takes what one says to the other, until it has said it all.
pub fn pass(mut from: impl Side, mut to: impl Side) {
    let _ = std::io::copy(&mut from, &mut to);
    to.shut(Shutdown::Write);
    // If nobody listens any more, whoever is still talking should know.
    from.shut(Shutdown::Read);
}

#[cfg(unix)]
pub fn connect(endpoint: &Path) -> std::io::Result<Stream> {
    Stream::connect(endpoint)
}

#[cfg(windows)]
pub fn connect(endpoint: &Path) -> std::io::Result<Stream> {
    Stream::connect_by_path(endpoint)
}

/// Starts answering agents in the background.
pub fn serve(endpoint: &Path, hub: Arc<Hub>, verifier: Verifier) -> Result<()> {
    if connect(endpoint).is_ok() {
        bail!("Agent Key Vault is already running.");
    }
    let accept = listen(endpoint).map_err(|e| Error(format!("Couldn't open the connection for agents: {e}")))?;
    let verifier = Arc::new(verifier);
    std::thread::spawn(move || {
        loop {
            match accept() {
                Ok(stream) => {
                    let (hub, verifier) = (hub.clone(), verifier.clone());
                    std::thread::spawn(move || answer(stream, &hub, &verifier));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    });
    Ok(())
}

#[cfg(unix)]
pub(crate) fn listen(endpoint: &Path) -> std::io::Result<impl Fn() -> std::io::Result<Stream> + Send + 'static> {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let _ = std::fs::remove_file(endpoint);
    let listener = UnixListener::bind(endpoint)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;
    Ok(move || listener.accept().map(|(stream, _)| stream))
}

#[cfg(windows)]
pub(crate) fn listen(endpoint: &Path) -> std::io::Result<impl Fn() -> std::io::Result<Stream> + Send + 'static> {
    use interprocess::os::windows::named_pipe::{PipeListenerOptions, PipeMode, pipe_mode::Bytes};
    let listener = PipeListenerOptions::new().path(endpoint).mode(PipeMode::Bytes).create_duplex::<Bytes>()?;
    Ok(move || listener.accept())
}

/// What happens after the reply.
enum After {
    Nothing,
    Send(Box<dyn Read + Send>),
    Stay(Box<dyn Stays>),
}

struct Wire<'a> {
    stream: &'a Stream,
    after: RefCell<After>,
}

impl Line for Wire<'_> {
    fn is_connected(&self) -> bool {
        is_connected(self.stream)
    }

    fn upload(&self) -> Result<Box<dyn Read + '_>> {
        write(self.stream, &Reply { is_ready: true, ..Default::default() })?;
        // It may come from another command, which takes its time.
        set_patience(self.stream, Some(Duration::from_secs(10 * 60)));
        Ok(Box::new(receive(self.stream)))
    }

    fn follow_with(&self, body: Box<dyn Read + Send>) -> std::result::Result<(), Box<dyn Read + Send>> {
        self.after.replace(After::Send(body));
        Ok(())
    }

    fn stay(&self, what: Box<dyn Stays>) -> Result<()> {
        self.after.replace(After::Stay(what));
        Ok(())
    }
}

fn answer(stream: Stream, hub: &Arc<Hub>, verifier: &Verifier) {
    set_patience(&stream, Some(Duration::from_secs(10)));
    // Read before turning anyone away, or they could still be writing and miss the reason.
    let call = read::<Call>(&stream);
    let refuse = |error: String| drop(write(&stream, &Reply { error: Some(error), ..Default::default() }));
    if !verifier.accepts(&stream) {
        return refuse("Only the akv tool that came with the running Agent Key Vault app can connect. If the app was just updated, quit and reopen it.".into());
    }
    let call = match call {
        Ok(call) => call,
        Err(error) => return refuse(error.0),
    };
    let wire = Wire { stream: &stream, after: RefCell::new(After::Nothing) };
    let reply = hub.handle(call, &Peer::of(&stream), &wire);
    if write(&stream, &reply).is_err() {
        return;
    }
    match wire.after.into_inner() {
        After::Send(mut body) if reply.has_more => drop(send(&stream, &mut body)),
        After::Stay(what) if reply.error.is_none() => {
            set_patience(&stream, Some(LOOK_EVERY));
            // It says nothing else, so this ends when the other side does.
            while !what.is_over()
                && (&stream).read(&mut [0]).is_err_and(|error| [ErrorKind::WouldBlock, ErrorKind::TimedOut, ErrorKind::Interrupted].contains(&error.kind()))
            {
            }
        }
        _ => {}
    }
}

#[cfg(unix)]
fn set_patience(stream: &Stream, patience: Option<Duration>) {
    let _ = stream.set_read_timeout(patience);
}

#[cfg(windows)]
fn set_patience(_: &Stream, _: Option<Duration>) {}

#[cfg(unix)]
pub(crate) fn is_connected(stream: &Stream) -> bool {
    use std::os::fd::AsRawFd;
    let mut byte = 0u8;
    // SAFETY: the buffer holds one byte.
    let count = unsafe { libc::recv(stream.as_raw_fd(), (&raw mut byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    count > 0 || count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(windows)]
pub(crate) fn is_connected(_: &Stream) -> bool {
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn files_go_in_pieces() {
        let (one, other) = Stream::pair().unwrap();
        let sent = |size: usize| (0..size).map(|i| i as u8).collect::<Vec<_>>();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for size in [0, 5, PIECE, PIECE * 2 + 7] {
                    send(&one, &mut sent(size).as_slice()).unwrap();
                }
                struct Broken;
                impl Read for Broken {
                    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                        Err(IoError::other("the disk is gone"))
                    }
                }
                send(&one, &mut sent(9).as_slice().chain(Broken)).unwrap();
                write(&one, &"after").unwrap();
            });
            for size in [0, 5, PIECE] {
                let mut got = Vec::new();
                receive(&other).read_to_end(&mut got).unwrap();
                assert!(got == sent(size));
            }
            // What nobody reads doesn't get in the way of what comes next.
            receive(&other).read_exact(&mut [0; 3]).unwrap();
            let error = receive(&other).read_to_end(&mut Vec::new()).unwrap_err();
            assert_eq!(error.to_string(), "the disk is gone");
            assert_eq!(read::<String>(&other).unwrap(), "after");
        });
    }
}
