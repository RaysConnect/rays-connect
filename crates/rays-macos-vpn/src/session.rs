//! Root-only standalone macOS session lifecycle. This module is not called by app startup; a
//! caller must present the digest from a fresh read-only plan before routes are changed.

use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    route_apply::{self, MacRouteBackend, RouteError},
    Config, Error, RoutePlan,
};

pub const STATE_DIR: &str = "/var/run/rays-macos-vpn";
pub const JOURNAL_PATH: &str = "/var/run/rays-macos-vpn/routes.json";
pub const LOCK_PATH: &str = "/var/run/rays-macos-vpn/helper.lock";
// This sibling is traversable by the dedicated UI group; STATE_DIR itself stays 0700.
pub const CONTROL_PATH: &str = "/var/run/rays-macos-vpn-control/control.sock";
const SOCKS_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const BRIDGE_READY_TIMEOUT: Duration = Duration::from_secs(10);
const BRIDGE_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const TUN_IPV6_ADDRESS: &str = "fd00:7261:7973::1";

pub struct HelperLock(File);

impl HelperLock {
    pub fn acquire(path: &Path) -> Result<Self, Error> {
        if path != Path::new(LOCK_PATH) {
            return Err(Error::UnsafeStatePath);
        }
        ensure_private_state_dir(path.parent().ok_or(Error::UnsupportedPlatform)?)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Error::Bridge)?;
        let metadata = file.metadata().map_err(|_| Error::Bridge)?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Bridge);
        }
        // SAFETY: flock operates on the owned open file descriptor and does not retain pointers.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Bridge);
        }
        Ok(Self(file))
    }
}

impl Drop for HelperLock {
    fn drop(&mut self) {
        // SAFETY: this is the still-owned descriptor on which this value acquired the lock.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub struct MacTunnelSession {
    cancel: CancellationToken,
    worker: Option<JoinHandle<Result<usize, Error>>>,
    journal: PathBuf,
    routes: MacRouteBackend,
    _lock: Option<HelperLock>,
    pub interface: String,
    stopped: bool,
}

impl MacTunnelSession {
    /// Whether the packet task returned without an explicit successful stop.
    pub fn worker_finished(&self) -> bool {
        self.worker.as_ref().is_some_and(JoinHandle::is_finished)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Recover only exact routes/DNS entries from an earlier crashed helper, then start only if
    /// the route plan still has the digest explicitly approved by the local operator.
    pub async fn start_approved(config: Config, approved_digest: &str) -> Result<Self, Error> {
        let lock = HelperLock::acquire(Path::new(LOCK_PATH))?;
        Self::start_approved_with_lock(config, approved_digest, lock).await
    }

    /// Variant for a launcher that must acquire the singleton lock before binding its IPC socket.
    pub async fn start_approved_with_lock(
        config: Config,
        approved_digest: &str,
        lock: HelperLock,
    ) -> Result<Self, Error> {
        config.validate()?;
        if !config.ipv6_enabled {
            return Err(Error::Ipv6CaptureRequired);
        }
        let journal = PathBuf::from(JOURNAL_PATH);
        let routes = MacRouteBackend;
        if journal.exists() {
            return Err(Error::RecoveryRequired);
        }
        let mut routes = routes;

        let snapshot = crate::snapshot_system()?;
        let plan = RoutePlan::create(&config, &snapshot)?;
        if plan.digest()? != approved_digest {
            return Err(Error::StalePlanApproval);
        }
        timeout(SOCKS_CHECK_TIMEOUT, TcpStream::connect(config.socks_addr))
            .await
            .map_err(|_| Error::SocksUnavailable)?
            .map_err(|_| Error::SocksUnavailable)?;

        // A local TUN address must not make an IPv4-only exit look dual-stack.
        // ipstack accepts TCP locally before SOCKS CONNECT completes, so browsers
        // otherwise select IPv6 and fail later during TLS instead of trying IPv4.
        // Keep IPv6 capture routes regardless: lack of egress must never leak it.
        let ipv6_egress = supports_ipv6_egress(config.socks_addr).await;
        let (interface, device) = create_utun(&config, ipv6_egress)?;
        if let Err(error) =
            route_apply::apply_plan(&plan, &interface, &snapshot, &journal, &mut routes)
        {
            drop(device);
            return Err(map_route_error(error));
        }

        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let worker_config = config.clone();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            let future = crate::bridge_device(device, &worker_config, worker_cancel);
            tokio::pin!(future);
            std::future::poll_fn(|context| {
                let result = future.as_mut().poll(context);
                if result.is_pending() {
                    if let Some(sender) = ready_tx.take() {
                        let _ = sender.send(());
                    }
                }
                result
            })
            .await
        });

        let mut worker = worker;
        let ready = tokio::select! {
            result = timeout(BRIDGE_READY_TIMEOUT, ready_rx) => matches!(result, Ok(Ok(()))),
            _result = &mut worker => false,
        };
        if !ready {
            cancel.cancel();
            // Never restore routes or release the singleton lock until the packet worker is
            // definitely gone, even if startup cancellation takes longer than the stop budget.
            let _ = (&mut worker).await;
            let _ = route_apply::cleanup(&journal, &mut routes);
            return Err(Error::Bridge);
        }

        Ok(Self {
            cancel,
            worker: Some(worker),
            journal,
            routes,
            _lock: Some(lock),
            interface,
            stopped: false,
        })
    }

    /// Cancel packet processing, join its owner, then restore only entries that still match the
    /// route journal. A timeout or external route edit returns an error and keeps the journal.
    pub async fn stop(&mut self) -> Result<(), Error> {
        if self.stopped {
            return Ok(());
        }
        self.cancel.cancel();
        if let Some(worker) = self.worker.as_mut() {
            match timeout(BRIDGE_STOP_TIMEOUT, worker).await {
                Ok(Ok(Ok(_))) => self.worker = None,
                Ok(Ok(Err(_))) => self.worker = None,
                Ok(Err(_)) => self.worker = None,
                Err(_) => return Err(Error::Bridge),
            }
        }
        route_apply::cleanup(&self.journal, &mut self.routes).map_err(map_route_error)?;
        self.stopped = true;
        Ok(())
    }
}

/// Provision only the fixed IPC parent, separate from the 0700 route journal directory.
/// The dedicated UI group receives traversal but no listing or write permission.
#[cfg(target_os = "macos")]
pub fn prepare_control_parent(path: &Path, ui_gid: u32) -> Result<(), Error> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let parent = path.parent().ok_or(Error::UnsupportedPlatform)?;
    if parent != Path::new("/var/run/rays-macos-vpn-control") {
        return Err(Error::UnsupportedPlatform);
    }
    if !parent.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o710);
        match builder.create(parent) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Bridge),
        }
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| Error::Bridge)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        return Err(Error::Bridge);
    }
    let c_path =
        std::ffi::CString::new(parent.as_os_str().as_encoded_bytes()).map_err(|_| Error::Bridge)?;
    // SAFETY: path is the fixed validated helper directory and the helper runs as root.
    if unsafe { libc::chown(c_path.as_ptr(), 0, ui_gid) } != 0
        || fs::set_permissions(parent, fs::Permissions::from_mode(0o710)).is_err()
    {
        return Err(Error::Bridge);
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| Error::Bridge)?;
    if metadata.uid() != 0 || metadata.gid() != ui_gid || metadata.mode() & 0o777 != 0o710 {
        return Err(Error::Bridge);
    }
    for ancestor in parent.ancestors().skip(1) {
        let ancestor_metadata = fs::metadata(ancestor).map_err(|_| Error::Bridge)?;
        let traversable = ui_gid == 0
            || ancestor_metadata.mode() & 0o001 != 0
            || (ancestor_metadata.gid() == ui_gid && ancestor_metadata.mode() & 0o010 != 0);
        if !ancestor_metadata.is_dir() || ancestor_metadata.uid() != 0 || !traversable {
            return Err(Error::Bridge);
        }
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn prepare_control_parent(_path: &Path, _ui_gid: u32) -> Result<(), Error> {
    Err(Error::UnsupportedPlatform)
}

impl Drop for MacTunnelSession {
    fn drop(&mut self) {
        if self.stopped {
            return;
        }
        if let Some(worker) = self.worker.take() {
            if !worker.is_finished() {
                self.cancel.cancel();
                // Drop cannot await route restoration. Keep the process-wide lock held and
                // detach the cancelled worker; the journal remains for a later explicit recovery.
                if let Some(lock) = self._lock.take() {
                    std::mem::forget(lock);
                }
                std::mem::forget(worker);
            }
        }
        if route_apply::cleanup(&self.journal, &mut self.routes).is_ok() {
            self.stopped = true;
            self._lock.take();
        } else if let Some(lock) = self._lock.take() {
            // Cleanup conflict: keep concurrent helpers out until process exit.
            std::mem::forget(lock);
        }
    }
}

#[cfg(target_os = "macos")]
fn create_utun(config: &Config, ipv6_egress: bool) -> Result<(String, tun::AsyncDevice), Error> {
    use tun::AbstractDevice;
    let mut tun_config = tun::Configuration::default();
    tun_config
        .layer(tun::Layer::L3)
        .address(crate::TUN_ADDRESS)
        .destination(crate::TUN_PEER)
        .netmask(crate::TUN_NETMASK)
        .mtu(config.mtu)
        .up()
        .platform_config(|platform| {
            platform.packet_information(true);
            platform.enable_routing(false);
        });
    let device = tun::create_as_async(&tun_config)
        .map_err(|error| Error::RouteLifecycle(format!("TUN initialization: {error}")))?;
    let interface = device.tun_name().map_err(|_| Error::Bridge)?;
    if config.ipv6_enabled {
        // Darwin requires an IPv6 address before an IPv6 interface route can
        // be installed. A link-local address enables capture without becoming
        // a usable source for global destinations on an IPv4-only exit.
        let address = if ipv6_egress {
            TUN_IPV6_ADDRESS.to_owned()
        } else {
            format!("fe80::7261:7973:1%{interface}")
        };
        let output = std::process::Command::new("/sbin/ifconfig")
            .args([
                interface.as_str(),
                "inet6",
                address.as_str(),
                "prefixlen",
                if ipv6_egress { "128" } else { "64" },
                "alias",
            ])
            .output()
            .map_err(|_| Error::Bridge)?;
        if !output.status.success() {
            drop(device);
            return Err(Error::RouteLifecycle(format!(
                "IPv6 interface setup: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
    }
    Ok((interface, device))
}

#[cfg(not(target_os = "macos"))]
fn create_utun(_config: &Config, _ipv6_egress: bool) -> Result<(String, tun::AsyncDevice), Error> {
    Err(Error::UnsupportedPlatform)
}

fn ensure_private_state_dir(path: &Path) -> Result<(), Error> {
    if !path.exists() {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(Error::Bridge),
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Bridge)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::Bridge);
    }
    Ok(())
}

fn map_route_error(_error: RouteError) -> Error {
    Error::RouteLifecycle(_error.to_string())
}

/// Probe through the actual local proxy, not through the physical network. No DNS
/// lookup or application payload is sent. An inconclusive probe conservatively
/// avoids advertising a new IPv6 source address until the next VPN start.
async fn supports_ipv6_egress(socks: std::net::SocketAddr) -> bool {
    let probe = async {
        let mut socket = TcpStream::connect(socks).await?;
        socket.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await?;
        if greeting != [5, 0] {
            return Ok(false);
        }
        let address: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut request = vec![5, 1, 0, 4];
        request.extend_from_slice(&address.octets());
        request.extend_from_slice(&443u16.to_be_bytes());
        socket.write_all(&request).await?;
        let mut response = [0; 4];
        socket.read_exact(&mut response).await?;
        if response[..3] != [5, 0, 0] {
            return Ok(false);
        }
        let address_len = match response[3] {
            1 => 4,
            4 => 16,
            3 => socket.read_u8().await? as usize,
            _ => return Ok(false),
        };
        let mut bound = vec![0; address_len + 2];
        socket.read_exact(&mut bound).await?;
        Ok::<_, std::io::Error>(true)
    };
    matches!(timeout(Duration::from_secs(4), probe).await, Ok(Ok(true)))
}

#[cfg(test)]
mod egress_tests {
    use super::*;

    async fn probe_reply(reply: &'static [u8]) -> bool {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 22];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 4]);
            assert_eq!(&request[20..], &443u16.to_be_bytes());
            stream.write_all(reply).await.unwrap();
        });
        let supported = supports_ipv6_egress(address).await;
        peer.await.unwrap();
        supported
    }

    #[tokio::test]
    async fn ipv6_requires_successful_complete_socks_connect() {
        assert!(probe_reply(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await);
        assert!(!probe_reply(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await);
        assert!(!probe_reply(&[5, 0, 0, 4, 0]).await);
        assert!(!probe_reply(&[4, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await);
    }
}
