//! The local connection between `akv` and the app: one request and one reply, each a 4-byte length and JSON.

use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};

use crate::{
    Error, Result, bail,
    hub::Hub,
    peer::{Verifier, agent_name},
    proto::{Call, Reply},
};

const LARGEST_MESSAGE: usize = 40 * 1024 * 1024;

#[cfg(unix)]
pub type Stream = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type Stream = interprocess::os::windows::named_pipe::DuplexPipeStream<interprocess::os::windows::named_pipe::pipe_mode::Bytes>;

fn lost(_: std::io::Error) -> Error {
    Error("Lost the connection to Agent Key Vault.".into())
}

pub fn write<T: Serialize>(stream: &mut Stream, message: &T) -> Result<()> {
    let body = serde_json::to_vec(message).expect("plain data");
    // No flush: on Windows it waits until the other side has read everything, and both could wait forever.
    stream.write_all(&(body.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(&body)).map_err(lost)
}

pub fn read<T: DeserializeOwned>(stream: &mut Stream) -> Result<T> {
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
fn listen(endpoint: &Path) -> std::io::Result<impl Fn() -> std::io::Result<Stream> + Send + 'static> {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let _ = std::fs::remove_file(endpoint);
    let listener = UnixListener::bind(endpoint)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;
    Ok(move || listener.accept().map(|(stream, _)| stream))
}

#[cfg(windows)]
fn listen(endpoint: &Path) -> std::io::Result<impl Fn() -> std::io::Result<Stream> + Send + 'static> {
    use interprocess::os::windows::named_pipe::{PipeListenerOptions, PipeMode, pipe_mode::Bytes};
    let listener = PipeListenerOptions::new().path(endpoint).mode(PipeMode::Bytes).create_duplex::<Bytes>()?;
    Ok(move || listener.accept())
}

fn answer(mut stream: Stream, hub: &Hub, verifier: &Verifier) {
    #[cfg(unix)]
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    // Read before turning anyone away, or they could still be writing and miss the reason.
    let Ok(call) = read::<Call>(&mut stream) else { return };
    if !verifier.accepts(&stream) {
        let error = "Only the akv tool that came with the running Agent Key Vault app can connect. If the app was just updated, quit and reopen it.";
        let _ = write(&mut stream, &Reply { error: Some(error.into()), ..Default::default() });
        return;
    }
    let agent = agent_name(&stream);
    let reply = hub.handle(call, &agent, &|| is_connected(&stream));
    let _ = write(&mut stream, &reply);
}

#[cfg(unix)]
fn is_connected(stream: &Stream) -> bool {
    use std::os::fd::AsRawFd;
    let mut byte = 0u8;
    // SAFETY: the buffer holds one byte.
    let count = unsafe { libc::recv(stream.as_raw_fd(), (&raw mut byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    count > 0 || count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(windows)]
fn is_connected(_: &Stream) -> bool {
    true
}
