//! Lifecycle management for one explicitly selected `cloudflared` binary.
//!
//! The connector reads the remotely managed tunnel token from a protected file. The token itself
//! is never passed through argv, inherited environment variables, or application logs.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use thiserror::Error;
use tokio::{
    process::{Child, Command},
    sync::watch,
    task::JoinHandle,
    time::{sleep, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

const READY_BODY_LIMIT: usize = 8 * 1024;
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_READY_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConnectorError {
    #[error("invalid connector options")]
    InvalidOptions,
    #[error("connector token file must be a private regular file in a private directory")]
    UnsafeTokenFile,
    #[error("connector binary could not be started")]
    Spawn,
    #[error("connector exited before becoming ready")]
    ExitedBeforeReady,
    #[error("connector readiness endpoint returned an invalid response")]
    ReadinessRejected,
    #[error("connector readiness timed out")]
    ReadinessTimeout,
    #[error("connector readiness request failed")]
    ReadinessRequest,
    #[error("connector supervisor failed")]
    Supervisor,
}

/// Inputs for starting a connector. `binary_path` must be an absolute path to the trusted binary.
pub struct ConnectorOptions {
    pub binary_path: PathBuf,
    pub token_file: PathBuf,
    /// A loopback port to use for metrics and readiness, or `None` to reserve an ephemeral port.
    pub metrics_port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectorStatus {
    /// The process was spawned, but its Cloudflare connection has not been verified.
    Running,
    /// The local `/ready` endpoint returned cloudflared's valid ready JSON response.
    Ready,
    /// The child exited. A signal termination has no exit code.
    Exited { code: Option<i32>, success: bool },
}

/// Owns one child process and its cancellation/reaping task.
pub struct CloudflaredConnector {
    metrics_addr: SocketAddr,
    state: watch::Sender<ConnectorStatus>,
    cancel: CancellationToken,
    supervisor: Option<JoinHandle<()>>,
    client: reqwest::Client,
}

impl CloudflaredConnector {
    pub async fn start(options: ConnectorOptions) -> Result<Self, ConnectorError> {
        Self::start_with_protocol(options, "auto").await
    }

    /// HTTP/2 avoids requiring UDP reachability on the origin-to-edge link.
    pub async fn start_with_protocol(
        options: ConnectorOptions,
        protocol: &str,
    ) -> Result<Self, ConnectorError> {
        if !matches!(protocol, "auto" | "http2" | "quic") {
            return Err(ConnectorError::InvalidOptions);
        }
        validate_binary(&options.binary_path)?;
        validate_token_file(&options.token_file)?;
        let port = match options.metrics_port {
            Some(0) => return Err(ConnectorError::InvalidOptions),
            Some(port) => {
                let listener = tokio::net::TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port,
                ))
                .await
                .map_err(|_| ConnectorError::InvalidOptions)?;
                drop(listener);
                port
            }
            None => {
                let listener = tokio::net::TcpListener::bind(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    0,
                ))
                .await
                .map_err(|_| ConnectorError::InvalidOptions)?;
                let port = listener
                    .local_addr()
                    .map_err(|_| ConnectorError::InvalidOptions)?
                    .port();
                drop(listener);
                port
            }
        };
        let metrics_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let metrics = metrics_addr.to_string();
        let token_path = options
            .token_file
            .to_str()
            .ok_or(ConnectorError::InvalidOptions)?;

        // Remove inherited token overrides: only the explicitly validated file may authenticate
        // the child. Other environment settings (for example proxy and certificate settings) stay
        // available to the operator's trusted binary.
        let mut command = Command::new(&options.binary_path);
        command
            .arg("tunnel")
            .arg("--no-autoupdate")
            .arg("--loglevel")
            .arg("error")
            .arg("--metrics")
            .arg(metrics)
            .arg("--protocol")
            .arg(protocol)
            .arg("run")
            .arg("--token-file")
            .arg(token_path)
            .env_remove("TUNNEL_TOKEN")
            .env_remove("TUNNEL_TOKEN_FILE")
            .env_remove("RAYS_CLOUDFLARE_API_TOKEN")
            .env_remove("RAYS_ADMIN_PASSWORD")
            .env_remove("RAYS_ADMIN_TOTP_SEED")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        let child = command.spawn().map_err(|_| ConnectorError::Spawn)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| ConnectorError::InvalidOptions)?;
        let (state, _) = watch::channel(ConnectorStatus::Running);
        let cancel = CancellationToken::new();
        let supervisor = tokio::spawn(supervise(
            child,
            cancel.clone(),
            state.clone(),
            STOP_TIMEOUT,
        ));
        Ok(Self {
            metrics_addr,
            state,
            cancel,
            supervisor: Some(supervisor),
            client,
        })
    }

    pub fn status(&self) -> ConnectorStatus {
        self.state.borrow().clone()
    }

    /// Returns the loopback metrics/readiness address assigned to this child.
    pub fn metrics_addr(&self) -> SocketAddr {
        self.metrics_addr
    }

    /// Loop until cloudflared reports an active edge connection, the child exits, or the bounded
    /// timeout elapses. A malformed HTTP 200 is rejected rather than treated as healthy.
    pub async fn wait_ready(&mut self, wait: Duration) -> Result<(), ConnectorError> {
        if wait.is_zero() || wait > MAX_READY_TIMEOUT {
            return Err(ConnectorError::InvalidOptions);
        }
        let deadline = Instant::now() + wait;
        loop {
            if matches!(self.status(), ConnectorStatus::Exited { .. }) {
                return Err(ConnectorError::ExitedBeforeReady);
            }
            match ready_probe(&self.client, self.metrics_addr).await {
                Ok(true) => {
                    self.state.send_replace(ConnectorStatus::Ready);
                    return Ok(());
                }
                Ok(false) => {}
                Err(ProbeError::Rejected) => {
                    self.stop().await?;
                    return Err(ConnectorError::ReadinessRejected);
                }
                Err(ProbeError::Unavailable) => {}
            }
            if Instant::now() >= deadline {
                self.stop().await?;
                return Err(ConnectorError::ReadinessTimeout);
            }
            tokio::select! {
                _ = sleep(Duration::from_millis(100)) => {},
                _ = self.cancel.cancelled() => return Err(ConnectorError::ExitedBeforeReady),
            }
        }
    }

    /// Requests graceful termination, then kills and reaps the child if it does not stop promptly.
    pub async fn stop(&mut self) -> Result<(), ConnectorError> {
        self.cancel.cancel();
        if let Some(task) = self.supervisor.take() {
            task.await.map_err(|_| ConnectorError::Supervisor)?;
        }
        Ok(())
    }
}

impl Drop for CloudflaredConnector {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn supervise(
    mut child: Child,
    cancel: CancellationToken,
    state: watch::Sender<ConnectorStatus>,
    stop_timeout: Duration,
) {
    tokio::select! {
        result = child.wait() => set_exit_state(&state, result),
        _ = cancel.cancelled() => {
            set_exit_state(&state, terminate_and_reap(&mut child, stop_timeout).await);
        }
    }
}

fn set_exit_state(
    state: &watch::Sender<ConnectorStatus>,
    result: Result<std::process::ExitStatus, std::io::Error>,
) {
    let (code, success) = match result {
        Ok(status) => (status.code(), status.success()),
        Err(_) => (None, false),
    };
    state.send_replace(ConnectorStatus::Exited { code, success });
}

async fn terminate_and_reap(
    child: &mut Child,
    stop_timeout: Duration,
) -> Result<std::process::ExitStatus, std::io::Error> {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: this signals only the PID returned by Tokio for the child this supervisor owns.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    let _ = child.start_kill();

    match timeout(stop_timeout, child.wait()).await {
        Ok(result) => result,
        Err(_) => {
            let _ = child.start_kill();
            child.wait().await
        }
    }
}

#[derive(Clone, Copy)]
enum ProbeError {
    Unavailable,
    Rejected,
}

async fn ready_probe(client: &reqwest::Client, addr: SocketAddr) -> Result<bool, ProbeError> {
    let response = client
        .get(format!("http://{addr}/ready"))
        .send()
        .await
        .map_err(|_| ProbeError::Unavailable)?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return if status.is_server_error() || status.is_client_error() {
            Ok(false)
        } else {
            Err(ProbeError::Rejected)
        };
    }
    if response
        .content_length()
        .is_some_and(|length| length as usize > READY_BODY_LIMIT)
    {
        return Err(ProbeError::Rejected);
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ProbeError::Unavailable)?
    {
        if body.len().saturating_add(chunk.len()) > READY_BODY_LIMIT {
            return Err(ProbeError::Rejected);
        }
        body.extend_from_slice(&chunk);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| ProbeError::Rejected)?;
    let ready = value.get("status").and_then(|v| v.as_u64()) == Some(200)
        && value
            .get("readyConnections")
            .and_then(|v| v.as_u64())
            .is_some_and(|count| count > 0)
        && value
            .get("connectorId")
            .and_then(|v| v.as_str())
            .is_some_and(valid_uuid);
    if ready {
        Ok(true)
    } else {
        Err(ProbeError::Rejected)
    }
}

fn valid_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    value.bytes().enumerate().all(|(index, byte)| match index {
        8 | 13 | 18 | 23 => byte == b'-',
        _ => byte.is_ascii_hexdigit(),
    })
}

fn validate_binary(path: &Path) -> Result<(), ConnectorError> {
    if !path.is_absolute() {
        return Err(ConnectorError::InvalidOptions);
    }
    let metadata = fs::metadata(path).map_err(|_| ConnectorError::InvalidOptions)?;
    if !metadata.is_file() {
        return Err(ConnectorError::InvalidOptions);
    }
    Ok(())
}

fn validate_token_file(path: &Path) -> Result<(), ConnectorError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ConnectorError::UnsafeTokenFile)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > 16 * 1024 {
        return Err(ConnectorError::UnsafeTokenFile);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent).map_err(|_| ConnectorError::UnsafeTokenFile)?;
    let parent_metadata = fs::metadata(parent).map_err(|_| ConnectorError::UnsafeTokenFile)?;
    if !parent_metadata.is_dir() {
        return Err(ConnectorError::UnsafeTokenFile);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o777 != 0o600
            || parent_metadata.uid() != unsafe { libc::geteuid() }
            || parent_metadata.mode() & 0o077 != 0
        {
            return Err(ConnectorError::UnsafeTokenFile);
        }
    }
    let token =
        zeroize::Zeroizing::new(fs::read(path).map_err(|_| ConnectorError::UnsafeTokenFile)?);
    let start = token
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(token.len());
    let end = token
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    let token = &token[start..end];
    if token.is_empty() || token.iter().any(|byte| !byte.is_ascii_graphic()) {
        return Err(ConnectorError::UnsafeTokenFile);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static NEXT_SCRIPT: AtomicUsize = AtomicUsize::new(0);

    fn quote(path: &Path) -> String {
        format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
    }

    fn fake_binary(directory: &Path, mode: &str) -> (PathBuf, PathBuf, PathBuf) {
        let id = NEXT_SCRIPT.fetch_add(1, Ordering::Relaxed);
        let script = directory.join(format!("fake-cloudflared-{id}"));
        let args_file = directory.join(format!("args-{id}.txt"));
        let pid_file = directory.join(format!("pid-{id}.txt"));
        let executable = std::env::current_exe().unwrap();
        let script_body = if mode == "exit" {
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexit 23\n",
                quote(&args_file)
            )
        } else {
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexport RAYS_FAKE_CONNECTOR_MODE={} RAYS_FAKE_CONNECTOR_PID={}\nexec {} --exact connector::tests::fake_cloudflared_child --nocapture -- \"$@\"\n",
                quote(&args_file),
                quote(Path::new(mode)),
                quote(&pid_file),
                quote(&executable),
            )
        };
        fs::write(&script, script_body).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        (script, args_file, pid_file)
    }

    fn token_file(directory: &Path, name: &str) -> PathBuf {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        options
            .open(&path)
            .unwrap()
            .write_all(b"secret-tunnel-token-for-test\n")
            .unwrap();
        path
    }

    fn assert_reaped(pid: u32) {
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            // SAFETY: signal 0 only checks whether the child PID still exists.
            let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
            if result == -1 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("connector child was not reaped");
    }

    async fn wait_for_fixture_listener(pid_file: &Path) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !pid_file.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("fake connector did not bind its listener");
    }

    #[test]
    fn fake_cloudflared_child() {
        let Ok(mode) = std::env::var("RAYS_FAKE_CONNECTOR_MODE") else {
            return;
        };
        let args: Vec<_> = std::env::args().collect();
        let arg_start = args.iter().position(|arg| arg == "--").unwrap() + 1;
        let child_args = &args[arg_start..];
        let metrics = child_args
            .windows(2)
            .find(|pair| pair[0] == "--metrics")
            .unwrap()[1]
            .clone();
        let metrics: SocketAddr = metrics.parse().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind(metrics).await.unwrap();
            fs::write(
                std::env::var_os("RAYS_FAKE_CONNECTOR_PID").unwrap(),
                std::process::id().to_string(),
            ).unwrap();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 1024];
                let count = socket.read(&mut request).await.unwrap();
                assert!(request[..count].starts_with(b"GET /ready HTTP/1.1"));
                let (status, body) = if mode == "html" {
                    ("200 OK", "<html>ready</html>")
                } else if mode == "not-ready" {
                    (
                        "503 Service Unavailable",
                        r#"{"status":503,"readyConnections":0,"connectorId":"123e4567-e89b-12d3-a456-426614174000"}"#,
                    )
                } else {
                    (
                        "200 OK",
                        r#"{"status":200,"readyConnections":1,"connectorId":"123e4567-e89b-12d3-a456-426614174000"}"#,
                    )
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
    }

    #[tokio::test]
    async fn starts_with_token_file_only_verifies_ready_json_and_reaps_child() {
        let directory = tempfile::tempdir().unwrap();
        let token = token_file(directory.path(), "token");
        let secret = fs::read_to_string(&token).unwrap();
        let (binary, args_file, pid_file) = fake_binary(directory.path(), "ready");
        let mut connector = CloudflaredConnector::start_with_protocol(
            ConnectorOptions {
                binary_path: binary,
                token_file: token,
                metrics_port: None,
            },
            "http2",
        )
        .await
        .unwrap();
        assert_eq!(connector.status(), ConnectorStatus::Running);
        wait_for_fixture_listener(&pid_file).await;
        connector.wait_ready(Duration::from_secs(3)).await.unwrap();
        assert_eq!(connector.status(), ConnectorStatus::Ready);
        let args = fs::read_to_string(args_file).unwrap();
        assert!(args.contains("--token-file"));
        assert!(args.contains("--protocol\nhttp2\n"));
        assert!(!args.contains(secret.trim()));
        assert_eq!(connector.metrics_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let pid: u32 = fs::read_to_string(pid_file).unwrap().parse().unwrap();
        connector.stop().await.unwrap();
        assert!(matches!(connector.status(), ConnectorStatus::Exited { .. }));
        assert_reaped(pid);
    }

    #[tokio::test]
    async fn rejects_html_200_and_reports_early_process_exit() {
        let directory = tempfile::tempdir().unwrap();
        let token = token_file(directory.path(), "token");
        let (binary, _, pid_file) = fake_binary(directory.path(), "html");
        let mut connector = CloudflaredConnector::start(ConnectorOptions {
            binary_path: binary,
            token_file: token.clone(),
            metrics_port: None,
        })
        .await
        .unwrap();
        wait_for_fixture_listener(&pid_file).await;
        assert_eq!(
            connector.wait_ready(Duration::from_secs(3)).await,
            Err(ConnectorError::ReadinessRejected)
        );
        assert!(matches!(connector.status(), ConnectorStatus::Exited { .. }));

        let (binary, _, _) = fake_binary(directory.path(), "exit");
        let mut connector = CloudflaredConnector::start(ConnectorOptions {
            binary_path: binary,
            token_file: token,
            metrics_port: None,
        })
        .await
        .unwrap();
        assert_eq!(
            connector.wait_ready(Duration::from_secs(3)).await,
            Err(ConnectorError::ExitedBeforeReady)
        );
        assert_eq!(
            connector.status(),
            ConnectorStatus::Exited {
                code: Some(23),
                success: false
            }
        );
    }

    #[tokio::test]
    async fn dropping_handle_cancels_and_reaps_its_child() {
        let directory = tempfile::tempdir().unwrap();
        let token = token_file(directory.path(), "drop-token");
        let (binary, _, pid_file) = fake_binary(directory.path(), "ready");
        let mut connector = CloudflaredConnector::start(ConnectorOptions {
            binary_path: binary,
            token_file: token,
            metrics_port: None,
        })
        .await
        .unwrap();
        wait_for_fixture_listener(&pid_file).await;
        connector.wait_ready(Duration::from_secs(3)).await.unwrap();
        let pid: u32 = fs::read_to_string(pid_file).unwrap().parse().unwrap();
        drop(connector);
        tokio::task::spawn_blocking(move || assert_reaped(pid))
            .await
            .unwrap();
    }

    #[test]
    fn rejects_symlink_and_non_private_token_files() {
        let directory = tempfile::tempdir().unwrap();
        let token = token_file(directory.path(), "token");
        let alias = directory.path().join("alias");
        symlink(&token, &alias).unwrap();
        assert_eq!(
            validate_token_file(&alias),
            Err(ConnectorError::UnsafeTokenFile)
        );
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            validate_token_file(&token),
            Err(ConnectorError::UnsafeTokenFile)
        );
    }
}
