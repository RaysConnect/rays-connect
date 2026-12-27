//! Narrow local control socket for a root-owned macOS route helper.
//!
//! The protocol intentionally supports only status inspection and stopping the helper's
//! already-owned session. It cannot start a session, select routes, or name filesystem paths.
//! Requests and responses are one bounded JSON object per newline: `{"command":"status"}` or
//! `{"command":"stop"}`. A successful stop response includes explicit `state:"stopped"`.

use std::ffi::CString;
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const MAX_REQUEST_BYTES: usize = 1024;
const MAX_RESPONSE_BYTES: usize = 2048;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

/// Status fields intentionally exclude tokens, profile contents, destinations, and route plans.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlStatus {
    pub state: HelperState,
    pub interface: Option<String>,
}

impl ControlStatus {
    pub fn validate(&self) -> Result<(), IpcError> {
        if let Some(interface) = &self.interface {
            if interface.len() > 32
                || !interface.starts_with("utun")
                || !interface[4..].bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(IpcError::InvalidStatus);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC is supported only on macOS")]
    UnsupportedPlatform,
    #[error("the route helper must run as root")]
    NotRoot,
    #[error("control socket path must be an absolute path with a filename")]
    InvalidPath,
    #[error("control socket parent must be a root-owned, non-writable directory")]
    UnsafeParent,
    #[error("a non-root control client requires a dedicated access group")]
    MissingAccessGroup,
    #[error("control socket already exists")]
    ExistingSocket,
    #[error("control socket has a live listener")]
    ActiveSocket,
    #[error("control socket permissions or ownership could not be secured")]
    SecureSocket,
    #[error("control socket I/O failed")]
    Io(#[source] io::Error),
    #[error("control request is too large or malformed")]
    InvalidRequest,
    #[error("control status is invalid or too large")]
    InvalidStatus,
}

/// A root-owned control listener. `try_serve_one` is nonblocking between connections and should
/// be polled by the helper's lifecycle loop. The caller supplies current status and a callback
/// which cancels only the route session already owned by this process.
pub struct ControlServer {
    listener: UnixListener,
    path: PathBuf,
    socket_identity: (u64, u64),
    allowed_uid: u32,
}

impl ControlServer {
    /// Bind a private root-owned socket. A group is required when the UI runs under a non-root
    /// UID; the socket is then root:group mode 0660, and every accepted peer is still checked
    /// with `getpeereid` against `allowed_uid`.
    #[cfg(target_os = "macos")]
    pub fn bind_root(
        path: impl AsRef<Path>,
        allowed_uid: u32,
        allowed_gid: Option<u32>,
    ) -> Result<Self, IpcError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(IpcError::NotRoot);
        }
        if allowed_uid != 0 && allowed_gid.is_none() {
            return Err(IpcError::MissingAccessGroup);
        }
        Self::bind_inner(path.as_ref(), allowed_uid, allowed_gid)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn bind_root(
        _path: impl AsRef<Path>,
        _allowed_uid: u32,
        _allowed_gid: Option<u32>,
    ) -> Result<Self, IpcError> {
        Err(IpcError::UnsupportedPlatform)
    }

    #[cfg(target_os = "macos")]
    fn bind_inner(
        path: &Path,
        allowed_uid: u32,
        allowed_gid: Option<u32>,
    ) -> Result<Self, IpcError> {
        let path = validate_socket_path(path, allowed_uid, allowed_gid)?;
        let listener = UnixListener::bind(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::AddrInUse {
                IpcError::ExistingSocket
            } else {
                IpcError::Io(error)
            }
        })?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = fs::remove_file(&path);
                return Err(IpcError::Io(error));
            }
        };
        if !metadata.file_type().is_socket() || metadata.uid() != 0 {
            let _ = fs::remove_file(&path);
            return Err(IpcError::SecureSocket);
        }
        let socket_identity = (metadata.dev(), metadata.ino());
        let gid = allowed_gid.unwrap_or(0);
        let c_path =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| IpcError::InvalidPath)?;
        if unsafe { libc::chown(c_path.as_ptr(), 0, gid) } != 0 {
            remove_owned_socket(&path, socket_identity);
            return Err(IpcError::SecureSocket);
        }
        let mode = if allowed_gid.is_some() { 0o660 } else { 0o600 };
        if fs::set_permissions(&path, fs::Permissions::from_mode(mode)).is_err() {
            remove_owned_socket(&path, socket_identity);
            return Err(IpcError::SecureSocket);
        }
        if let Err(error) = listener.set_nonblocking(true) {
            remove_owned_socket(&path, socket_identity);
            return Err(IpcError::Io(error));
        }
        Ok(Self {
            listener,
            path,
            socket_identity,
            allowed_uid,
        })
    }

    /// Process at most one local request. Returns `false` when no client is waiting. The stop
    /// callback must return success only after the packet worker has joined and route/DNS
    /// restoration has completed. A successful stop response also includes `state: "stopped"`;
    /// clients should keep the SOCKS listener alive until they receive that response.
    #[cfg(target_os = "macos")]
    pub fn try_serve_one<E>(
        &self,
        status: impl FnOnce() -> ControlStatus,
        mut stop_owned_session: impl FnMut() -> Result<(), E>,
    ) -> Result<bool, IpcError> {
        let (mut stream, _) = match self.listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(IpcError::Io(error)),
        };
        if stream.set_nonblocking(false).is_err()
            || !peer_uid(&stream).is_ok_and(|uid| peer_is_allowed(uid, self.allowed_uid))
            || stream.set_read_timeout(Some(IO_TIMEOUT)).is_err()
            || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
        {
            return Ok(true);
        }
        let Ok(request) = read_request(&mut stream) else {
            return Ok(true);
        };
        match request.command.as_str() {
            "status" => {
                let status = status();
                status.validate()?;
                let response = Response {
                    ok: true,
                    status: Some(status),
                    error: None,
                };
                drop(write_response(&mut stream, &response));
            }
            "stop" => {
                let stop_completed = stop_owned_session().is_ok();
                let final_status = status();
                final_status.validate()?;
                let stopped = stop_acknowledged(stop_completed, &final_status);
                drop(write_response(
                    &mut stream,
                    &Response {
                        ok: stopped,
                        status: Some(final_status),
                        error: (!stopped).then_some("stop_failed"),
                    },
                ));
            }
            _ => {}
        }
        Ok(true)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn try_serve_one<E>(
        &self,
        _status: impl FnOnce() -> ControlStatus,
        _stop_owned_session: impl FnMut() -> Result<(), E>,
    ) -> Result<bool, IpcError> {
        Err(IpcError::UnsupportedPlatform)
    }
}

/// Remove a stale fixed-path control socket after the caller has acquired the helper's
/// singleton lock. This function never removes an active listener, regular file, symlink, or
/// socket whose owner/group/mode differs from the expected root-owned control endpoint.
#[cfg(target_os = "macos")]
pub fn remove_stale_socket_under_singleton_lock(
    _singleton_lock: &crate::session::HelperLock,
    path: impl AsRef<Path>,
    allowed_uid: u32,
    allowed_gid: Option<u32>,
) -> Result<bool, IpcError> {
    if allowed_uid != 0 && allowed_gid.is_none() {
        return Err(IpcError::MissingAccessGroup);
    }
    let path = validate_socket_parent(path.as_ref(), allowed_uid, allowed_gid)?;
    recover_stale_socket_file(&path, 0, allowed_gid, |path| {
        UnixStream::connect(path).map(drop)
    })
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        remove_owned_socket(&self.path, self.socket_identity);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    command: String,
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<ControlStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
}

fn validate_socket_path(
    path: &Path,
    allowed_uid: u32,
    allowed_gid: Option<u32>,
) -> Result<PathBuf, IpcError> {
    let path = validate_socket_parent(path, allowed_uid, allowed_gid)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => return Err(IpcError::ExistingSocket),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(IpcError::Io(error)),
    }
    Ok(path)
}

fn validate_socket_parent(
    path: &Path,
    allowed_uid: u32,
    allowed_gid: Option<u32>,
) -> Result<PathBuf, IpcError> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(IpcError::InvalidPath);
    }
    let parent = path.parent().ok_or(IpcError::InvalidPath)?;
    let canonical_parent = fs::canonicalize(parent).map_err(IpcError::Io)?;
    let metadata = fs::symlink_metadata(&canonical_parent).map_err(IpcError::Io)?;
    if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(IpcError::UnsafeParent);
    }
    let mode = metadata.mode();
    let client_can_traverse = allowed_uid == 0
        || mode & 0o001 != 0
        || (allowed_gid == Some(metadata.gid()) && mode & 0o010 != 0);
    if !client_can_traverse {
        return Err(IpcError::UnsafeParent);
    }
    Ok(canonical_parent.join(path.file_name().ok_or(IpcError::InvalidPath)?))
}

fn recover_stale_socket_file(
    path: &Path,
    expected_uid: u32,
    expected_gid: Option<u32>,
    connect: impl FnOnce(&Path) -> io::Result<()>,
) -> Result<bool, IpcError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(IpcError::Io(error)),
    };
    validate_stale_candidate(&metadata, expected_uid, expected_gid)?;
    let identity = (metadata.dev(), metadata.ino());
    match connect(path) {
        Ok(()) => return Err(IpcError::ActiveSocket),
        Err(error) if is_stale_connect_error(&error) => {}
        Err(error) => return Err(IpcError::Io(error)),
    }
    let current = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(IpcError::Io(error)),
    };
    validate_stale_candidate(&current, expected_uid, expected_gid)?;
    if (current.dev(), current.ino()) != identity {
        return Err(IpcError::ExistingSocket);
    }
    fs::remove_file(path).map_err(IpcError::Io)?;
    Ok(true)
}

fn validate_stale_candidate(
    metadata: &fs::Metadata,
    expected_uid: u32,
    expected_gid: Option<u32>,
) -> Result<(), IpcError> {
    let expected_mode = if expected_gid.is_some() { 0o660 } else { 0o600 };
    if !metadata.file_type().is_socket()
        || metadata.uid() != expected_uid
        || metadata.gid() != expected_gid.unwrap_or(0)
        || metadata.mode() & 0o777 != expected_mode
    {
        return Err(IpcError::SecureSocket);
    }
    Ok(())
}

fn is_stale_connect_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
    )
}

fn read_request(stream: &mut UnixStream) -> Result<Request, IpcError> {
    let mut bytes = Vec::with_capacity(128);
    let mut byte = [0; 1];
    loop {
        let count = stream.read(&mut byte).map_err(IpcError::Io)?;
        if count == 0 {
            return Err(IpcError::InvalidRequest);
        }
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() >= MAX_REQUEST_BYTES {
            return Err(IpcError::InvalidRequest);
        }
        bytes.push(byte[0]);
    }
    parse_request(&bytes)
}

fn parse_request(bytes: &[u8]) -> Result<Request, IpcError> {
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(IpcError::InvalidRequest);
    }
    serde_json::from_slice(bytes).map_err(|_| IpcError::InvalidRequest)
}

fn remove_owned_socket(path: &Path, identity: (u64, u64)) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_socket() && (metadata.dev(), metadata.ino()) == identity {
        let _ = fs::remove_file(path);
    }
}

fn peer_is_allowed(peer_uid: u32, allowed_uid: u32) -> bool {
    peer_uid == allowed_uid
}

fn stop_acknowledged(cleanup_completed: bool, status: &ControlStatus) -> bool {
    cleanup_completed && status.state == HelperState::Stopped
}

fn write_response(stream: &mut UnixStream, response: &Response) -> Result<(), IpcError> {
    let mut bytes = serde_json::to_vec(response).map_err(|_| IpcError::InvalidStatus)?;
    if bytes.len() + 1 > MAX_RESPONSE_BYTES {
        return Err(IpcError::InvalidStatus);
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).map_err(IpcError::Io)
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<u32, IpcError> {
    let mut uid = 0;
    let mut gid = 0;
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if result != 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    let _ = gid;
    Ok(uid)
}

#[cfg(not(target_os = "macos"))]
fn peer_uid(_stream: &UnixStream) -> Result<u32, IpcError> {
    Err(IpcError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn requests_and_status_are_bounded_and_strict() {
        assert_eq!(
            parse_request(br#"{"command":"status"}"#).unwrap().command,
            "status"
        );
        assert!(parse_request(br#"{"command":"status","path":"/tmp/x"}"#).is_err());
        assert!(parse_request(&vec![b'x'; MAX_REQUEST_BYTES + 1]).is_err());
        assert!(ControlStatus {
            state: HelperState::Running,
            interface: Some("utun7".into())
        }
        .validate()
        .is_ok());
        assert!(ControlStatus {
            state: HelperState::Running,
            interface: Some("utun../../x".into())
        }
        .validate()
        .is_err());
        assert!(peer_is_allowed(501, 501));
        assert!(!peer_is_allowed(502, 501));
        assert!(stop_acknowledged(
            true,
            &ControlStatus {
                state: HelperState::Stopped,
                interface: None,
            }
        ));
        assert!(!stop_acknowledged(
            true,
            &ControlStatus {
                state: HelperState::Stopping,
                interface: Some("utun9".into()),
            }
        ));
        assert!(!stop_acknowledged(
            false,
            &ControlStatus {
                state: HelperState::Stopped,
                interface: None,
            }
        ));
    }

    #[test]
    fn status_response_is_bounded_and_contains_only_safe_fields() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        write_response(
            &mut server,
            &Response {
                ok: true,
                status: Some(ControlStatus {
                    state: HelperState::Running,
                    interface: Some("utun4".into()),
                }),
                error: None,
            },
        )
        .unwrap();
        drop(server);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert_eq!(
            response,
            "{\"ok\":true,\"status\":{\"state\":\"running\",\"interface\":\"utun4\"}}\n"
        );
    }

    #[test]
    fn socket_path_validation_requires_a_private_root_directory() {
        let relative = Path::new("control.sock");
        assert!(matches!(
            validate_socket_path(relative, 501, Some(20)),
            Err(IpcError::InvalidPath)
        ));
        let parent = std::env::temp_dir();
        let path = parent.join("rays-control-test.sock");
        if unsafe { libc::geteuid() } != 0 {
            assert!(matches!(
                validate_socket_path(&path, 501, Some(20)),
                Err(IpcError::UnsafeParent)
            ));
        }
    }

    #[test]
    fn drop_never_removes_a_replacement_socket_inode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        let identity = (metadata.dev(), metadata.ino());
        fs::remove_file(&path).unwrap();
        File::create(&path).unwrap();
        remove_owned_socket(&path, identity);
        assert!(path.is_file());
        drop(listener);
    }

    #[test]
    fn stale_socket_recovery_preserves_live_then_removes_refused_socket() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = Some(unsafe { libc::getegid() });

        let live =
            recover_stale_socket_file(&path, uid, gid, |path| UnixStream::connect(path).map(drop));
        assert!(matches!(live, Err(IpcError::ActiveSocket)));
        assert!(path.exists());
        drop(listener);

        let removed =
            recover_stale_socket_file(&path, uid, gid, |path| UnixStream::connect(path).map(drop))
                .unwrap();
        assert!(removed);
        assert!(!path.exists());
    }

    #[test]
    fn stale_socket_recovery_keeps_replacement_inode_and_non_socket_paths() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = Some(unsafe { libc::getegid() });
        drop(listener);

        let result = recover_stale_socket_file(&path, uid, gid, |path| {
            fs::remove_file(path)?;
            File::create(path)?;
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "stale listener",
            ))
        });
        assert!(matches!(result, Err(IpcError::SecureSocket)));
        assert!(path.is_file());
    }

    #[test]
    fn only_connection_refused_or_missing_path_marks_a_socket_stale() {
        assert!(is_stale_connect_error(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(is_stale_connect_error(&io::Error::from(
            io::ErrorKind::NotFound
        )));
        assert!(!is_stale_connect_error(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(!is_stale_connect_error(&io::Error::from(
            io::ErrorKind::WouldBlock
        )));
    }
}
