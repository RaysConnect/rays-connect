//! Fixed, status/stop-only client for the locally installed macOS route helper.
//! The app never asks this socket to install, start, or select routes.

use std::{
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        io::AsRawFd,
        net::UnixStream,
    },
    path::Path,
    time::Duration,
};

use serde::{Deserialize, Serialize};

pub const CONTROL_PATH: &str = "/var/run/rays-macos-vpn-control/control.sock";
const MAX_REPLY: usize = 2048;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HelperStatus {
    pub state: HelperState,
    pub interface: Option<String>,
}

impl HelperStatus {
    fn validate(&self) -> Result<(), IpcFailure> {
        if let Some(interface) = &self.interface {
            if interface.len() > 32
                || !interface.starts_with("utun")
                || interface.len() == 4
                || !interface.as_bytes()[4..].iter().all(u8::is_ascii_digit)
            {
                return Err(IpcFailure::InvalidResponse);
            }
        }
        if self.state == HelperState::Running && self.interface.is_none() {
            return Err(IpcFailure::InvalidResponse);
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    ok: bool,
    status: Option<HelperStatus>,
    #[allow(dead_code)]
    error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IpcFailure {
    Unavailable,
    InvalidResponse,
    Rejected,
    Untrusted,
}

pub fn status_blocking() -> Result<HelperStatus, IpcFailure> {
    request_blocking(Path::new(CONTROL_PATH), "status", true).and_then(status_response)
}

pub async fn status() -> Result<HelperStatus, IpcFailure> {
    request(Path::new(CONTROL_PATH), "status")
        .await
        .and_then(status_response)
}

fn status_response(response: Response) -> Result<HelperStatus, IpcFailure> {
    if !response.ok {
        return Err(IpcFailure::Rejected);
    }
    let status = response.status.ok_or(IpcFailure::InvalidResponse)?;
    status.validate()?;
    Ok(status)
}

/// The stop command succeeds only after the helper has synchronously restored routes/DNS and
/// joined its worker. The caller must still query status separately before stopping SOCKS.
pub async fn stop() -> Result<HelperStatus, IpcFailure> {
    let response = request(Path::new(CONTROL_PATH), "stop").await?;
    let status = response.status.ok_or(IpcFailure::InvalidResponse)?;
    status.validate()?;
    if !response.ok || status.state != HelperState::Stopped {
        return Err(IpcFailure::Rejected);
    }
    Ok(status)
}

async fn request(path: &Path, command: &'static str) -> Result<Response, IpcFailure> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || request_blocking(&path, command, true))
        .await
        .map_err(|_| IpcFailure::Unavailable)?
}

fn request_blocking(
    path: &Path,
    command: &str,
    authenticate_peer: bool,
) -> Result<Response, IpcFailure> {
    if authenticate_peer {
        validate_control_endpoint(path)?;
    }
    let mut stream = UnixStream::connect(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            IpcFailure::Unavailable
        } else {
            IpcFailure::Untrusted
        }
    })?;
    if authenticate_peer {
        verify_root_peer(&stream)?;
        validate_control_endpoint(path).map_err(|_| IpcFailure::Untrusted)?;
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| IpcFailure::Untrusted)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| IpcFailure::Untrusted)?;
    let request = match command {
        "status" => b"{\"command\":\"status\"}\n".as_slice(),
        "stop" => b"{\"command\":\"stop\"}\n".as_slice(),
        _ => return Err(IpcFailure::InvalidResponse),
    };
    stream
        .write_all(request)
        .map_err(|_| IpcFailure::Untrusted)?;
    let mut bytes = Vec::with_capacity(256);
    stream
        .take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| IpcFailure::Untrusted)?;
    if bytes.len() > MAX_REPLY || !bytes.ends_with(b"\n") {
        return Err(IpcFailure::InvalidResponse);
    }
    serde_json::from_slice(&bytes).map_err(|_| IpcFailure::InvalidResponse)
}

fn validate_control_endpoint(path: &Path) -> Result<(), IpcFailure> {
    if path != Path::new(CONTROL_PATH) {
        return Err(IpcFailure::Untrusted);
    }
    let parent = path.parent().ok_or(IpcFailure::Untrusted)?;
    let parent_metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            IpcFailure::Unavailable
        } else {
            IpcFailure::Untrusted
        }
    })?;
    let parent_mode = parent_metadata.mode();
    if parent_metadata.file_type().is_symlink()
        || !parent_metadata.is_dir()
        || parent_metadata.uid() != 0
        || parent_mode & 0o022 != 0
        || parent_mode & 0o010 == 0
    {
        return Err(IpcFailure::Untrusted);
    }
    let socket_metadata = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            IpcFailure::Unavailable
        } else {
            IpcFailure::Untrusted
        }
    })?;
    if socket_metadata.file_type().is_symlink()
        || !socket_metadata.file_type().is_socket()
        || socket_metadata.uid() != 0
        || socket_metadata.mode() & 0o007 != 0
    {
        return Err(IpcFailure::Untrusted);
    }
    Ok(())
}

fn verify_root_peer(stream: &UnixStream) -> Result<(), IpcFailure> {
    #[cfg(target_os = "macos")]
    {
        let mut uid = u32::MAX;
        let mut gid = u32::MAX;
        // SAFETY: getpeereid writes two integers to valid pointers and does not retain them.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 || uid != 0 {
            return Err(IpcFailure::Untrusted);
        }
        let _ = gid;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `credentials` and `length` are valid writable buffers for SO_PEERCRED.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0 || credentials.uid != 0 {
            return Err(IpcFailure::Untrusted);
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = stream;
        Err(IpcFailure::Untrusted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::BufRead,
        os::unix::net::UnixListener,
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "rays-macos-vpn-ipc-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mock(path: &Path, reply: &'static str) -> thread::JoinHandle<String> {
        let listener = UnixListener::bind(path).unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut stream = std::io::BufReader::new(stream);
            let mut request = String::new();
            stream.read_line(&mut request).unwrap();
            stream.get_mut().write_all(reply.as_bytes()).unwrap();
            request
        })
    }

    #[test]
    fn status_is_bounded_typed_and_uses_status_command() {
        let dir = TempDir::new();
        let path = dir.path().join("helper.sock");
        let server = mock(
            &path,
            "{\"ok\":true,\"status\":{\"state\":\"running\",\"interface\":\"utun8\"},\"error\":null}\n",
        );
        let response = request_blocking(&path, "status", false).unwrap();
        assert_eq!(
            status_response(response).unwrap().state,
            HelperState::Running
        );
        assert_eq!(server.join().unwrap(), "{\"command\":\"status\"}\n");
    }

    #[test]
    fn stop_requires_explicit_stopped_acknowledgement() {
        let dir = TempDir::new();
        let path = dir.path().join("helper.sock");
        let server = mock(
            &path,
            "{\"ok\":true,\"status\":{\"state\":\"stopped\",\"interface\":null},\"error\":null}\n",
        );
        let response = request_blocking(&path, "stop", false).unwrap();
        assert!(response.ok);
        assert_eq!(response.status.unwrap().state, HelperState::Stopped);
        assert_eq!(server.join().unwrap(), "{\"command\":\"stop\"}\n");
    }

    #[test]
    fn malformed_or_oversized_replies_fail_closed() {
        let dir = TempDir::new();
        let path = dir.path().join("helper.sock");
        let server = mock(&path, "{\"ok\":true,\"state\":\"stopped\"}\n");
        assert_eq!(
            request_blocking(&path, "status", false).unwrap_err(),
            IpcFailure::InvalidResponse
        );
        server.join().unwrap();

        let path = dir.path().join("large.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufReader::new(&mut stream)
                .read_line(&mut line)
                .unwrap();
            stream
                .write_all(format!("{}\n", "x".repeat(MAX_REPLY)).as_bytes())
                .unwrap();
        });
        assert_eq!(
            request_blocking(&path, "status", false).unwrap_err(),
            IpcFailure::InvalidResponse
        );
        thread.join().unwrap();
    }

    #[test]
    fn status_parser_rejects_non_ok_and_invalid_running_interface() {
        let make_status = |state, interface| Response {
            ok: true,
            status: Some(HelperStatus { state, interface }),
            error: None,
        };
        assert_eq!(
            status_response(Response {
                ok: false,
                status: Some(HelperStatus {
                    state: HelperState::Stopped,
                    interface: None,
                }),
                error: Some("stop_failed".into()),
            })
            .unwrap_err(),
            IpcFailure::Rejected
        );
        for interface in [
            None,
            Some("lo0".into()),
            Some("utunx".into()),
            Some("utun123456789012345678901234567890".into()),
        ] {
            assert_eq!(
                status_response(make_status(HelperState::Running, interface)).unwrap_err(),
                IpcFailure::InvalidResponse
            );
        }
        assert_eq!(
            status_response(make_status(HelperState::Running, Some("utun8".into())))
                .unwrap()
                .interface
                .as_deref(),
            Some("utun8")
        );
    }

    #[test]
    fn endpoint_validator_rejects_non_fixed_socket_paths() {
        let dir = TempDir::new();
        assert_eq!(
            validate_control_endpoint(&dir.path().join("mock.sock")).unwrap_err(),
            IpcFailure::Untrusted
        );
    }

    #[test]
    fn peer_credentials_are_checked() {
        let dir = TempDir::new();
        let path = dir.path().join("peer.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || listener.accept().unwrap().0);
        let client = UnixStream::connect(path).unwrap();
        let peer = server.join().unwrap();
        // SAFETY: `geteuid` has no pointer arguments or other memory-safety preconditions.
        let actual_uid = unsafe { libc::geteuid() };
        if actual_uid == 0 {
            assert_eq!(verify_root_peer(&client), Ok(()));
        } else {
            assert_eq!(verify_root_peer(&client), Err(IpcFailure::Untrusted));
        }
        drop(peer);
    }
}
