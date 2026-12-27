//! Cancellable bridge between an Android `VpnService` TUN descriptor and the local Rays SOCKS
//! client. Android owns VPN consent, routes, DNS and service lifetime; this crate owns only the
//! descriptor duplicate and the bounded packet-to-SOCKS worker.

use std::{
    net::{IpAddr, SocketAddr},
    os::fd::OwnedFd,
    thread::JoinHandle,
    time::Duration,
};
#[cfg(any(target_os = "android", test))]
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    thread,
};
use thiserror::Error;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

pub const MAX_SESSIONS: usize = 1_200;
const MIN_MTU: u16 = 576;
const MAX_MTU: u16 = 9000;
const STOP_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The existing Rays SOCKS listener. It must be loopback so packet forwarding cannot target
    /// an arbitrary host from the privileged VPN service.
    pub socks_addr: SocketAddr,
    /// The DNS resolver to contact through the SOCKS listener using DNS-over-TCP.
    pub dns_resolver: IpAddr,
    /// Must match the Android VpnService routes and address-family policy.
    pub ipv6_enabled: bool,
    /// Must match the MTU configured on the VpnService.Builder.
    pub mtu: u16,
}

impl Config {
    pub fn validate(&self) -> Result<(), BridgeError> {
        if !self.socks_addr.ip().is_loopback()
            || self.socks_addr.port() == 0
            || self.dns_resolver.is_unspecified()
            || self.dns_resolver.is_multicast()
            || self.mtu < MIN_MTU
            || self.mtu > MAX_MTU
            || (self.ipv6_enabled && self.mtu < 1280)
        {
            return Err(BridgeError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Starting,
    Running,
    Stopping,
    Stopped { remaining_sessions: usize },
    Failed,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BridgeError {
    #[error("invalid Android VPN bridge configuration")]
    InvalidConfig,
    #[error("Android VPN bridge is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("Android VPN bridge worker could not start")]
    ThreadStart,
    #[error("Android VPN bridge worker failed")]
    WorkerFailed,
    #[error("Android VPN bridge worker panicked")]
    WorkerPanicked,
    #[error("Android VPN bridge stop timed out")]
    StopTimeout,
    #[error("Android VPN bridge status channel closed")]
    StatusClosed,
}

/// Owns the packet bridge worker. Dropping it requests cancellation; callers should await
/// `stop()` from `VpnService.onRevoke()` and `onDestroy()` so descriptor cleanup is complete.
pub struct BridgeHandle {
    cancel: CancellationToken,
    state: watch::Sender<Status>,
    status: watch::Receiver<Status>,
    worker: Option<JoinHandle<Result<usize, BridgeError>>>,
}

impl BridgeHandle {
    pub fn status(&self) -> Status {
        *self.status.borrow()
    }

    fn mark_stopping(&self) {
        self.state.send_if_modified(|status| {
            if matches!(*status, Status::Starting | Status::Running) {
                *status = Status::Stopping;
                true
            } else {
                false
            }
        });
    }

    /// Wait until the TUN device is registered with Tokio and the packet loop has reached its
    /// first pending read, or startup has failed. This does not prove that packets can reach the
    /// SOCKS listener or the remote network.
    pub async fn wait_running(&mut self, timeout: Duration) -> Result<(), BridgeError> {
        tokio::time::timeout(timeout, async {
            loop {
                match self.status() {
                    Status::Running => return Ok(()),
                    Status::Failed | Status::Stopped { .. } => {
                        return Err(BridgeError::WorkerFailed)
                    }
                    Status::Starting | Status::Stopping => {}
                }
                self.status
                    .changed()
                    .await
                    .map_err(|_| BridgeError::StatusClosed)?;
            }
        })
        .await
        .map_err(|_| BridgeError::StopTimeout)?
    }

    /// Request cancellation and wait for the worker to close its TUN descriptor duplicate.
    ///
    /// If the bounded wait expires, the handle retains the worker join handle so callers can
    /// retry `stop()` without losing ownership of the pending cleanup.
    pub async fn stop(&mut self) -> Result<usize, BridgeError> {
        self.stop_with_timeout(STOP_TIMEOUT).await
    }

    async fn stop_with_timeout(&mut self, timeout: Duration) -> Result<usize, BridgeError> {
        self.mark_stopping();
        self.cancel.cancel();
        tokio::time::timeout(timeout, self.join_worker())
            .await
            .map_err(|_| BridgeError::StopTimeout)?
    }

    /// Wait for unexpected worker completion. A caller should tear down the Android VPN interface
    /// if this returns, rather than leave a nominally connected but unserviced TUN route.
    pub async fn wait(mut self) -> Result<usize, BridgeError> {
        loop {
            if matches!(self.status(), Status::Stopped { .. } | Status::Failed) {
                break;
            }
            self.status
                .changed()
                .await
                .map_err(|_| BridgeError::StatusClosed)?;
        }
        self.join_worker().await
    }

    /// True once the worker thread has been joined and no retryable cleanup handle remains.
    pub fn is_joined(&self) -> bool {
        self.worker.is_none()
    }

    async fn join_worker(&mut self) -> Result<usize, BridgeError> {
        loop {
            let worker = self.worker.as_ref().ok_or(BridgeError::WorkerFailed)?;
            if worker.is_finished() {
                let worker = self.worker.take().ok_or(BridgeError::WorkerFailed)?;
                return match worker.join() {
                    Ok(result) => result,
                    Err(_) => Err(BridgeError::WorkerPanicked),
                };
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl Drop for BridgeHandle {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.mark_stopping();
            self.cancel.cancel();
        }
    }
}

/// Start the Android packet bridge using an owned TUN descriptor.
/// Ownership of `tun_fd` transfers into this function. The bridge duplicates it for the TUN
/// library and closes both owned descriptors when the worker stops.
#[cfg(target_os = "android")]
pub fn start(tun_fd: OwnedFd, config: Config) -> Result<BridgeHandle, BridgeError> {
    config.validate()?;
    spawn_worker(tun_fd, config, run_tun2proxy)
}

/// Fail closed when accidentally called from a desktop build. The Android app must not expose a
/// fake connected state on unsupported platforms.
#[cfg(not(target_os = "android"))]
pub fn start(_tun_fd: OwnedFd, _config: Config) -> Result<BridgeHandle, BridgeError> {
    Err(BridgeError::UnsupportedPlatform)
}

#[cfg(any(target_os = "android", test))]
fn spawn_worker(
    tun_fd: OwnedFd,
    config: Config,
    worker_fn: impl FnOnce(
            OwnedFd,
            Config,
            CancellationToken,
            watch::Sender<Status>,
        ) -> Result<usize, BridgeError>
        + Send
        + 'static,
) -> Result<BridgeHandle, BridgeError> {
    config.validate()?;
    let cancel = CancellationToken::new();
    let worker_cancel = cancel.clone();
    let (status_tx, status_rx) = watch::channel(Status::Starting);
    let handle_state = status_tx.clone();
    let worker = thread::Builder::new()
        .name("rays-android-tun".into())
        .spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                worker_fn(tun_fd, config, worker_cancel, status_tx.clone())
            }));
            match result {
                Ok(Ok(remaining_sessions)) => {
                    status_tx.send_replace(Status::Stopped { remaining_sessions });
                    Ok(remaining_sessions)
                }
                Ok(Err(error)) => {
                    status_tx.send_replace(Status::Failed);
                    Err(error)
                }
                Err(_) => {
                    status_tx.send_replace(Status::Failed);
                    Err(BridgeError::WorkerPanicked)
                }
            }
        })
        .map_err(|_| BridgeError::ThreadStart)?;
    Ok(BridgeHandle {
        cancel,
        state: handle_state,
        status: status_rx,
        worker: Some(worker),
    })
}

#[cfg(target_os = "android")]
fn run_tun2proxy(
    tun_fd: OwnedFd,
    config: Config,
    cancel: CancellationToken,
    status: watch::Sender<Status>,
) -> Result<usize, BridgeError> {
    use std::{
        future::{poll_fn, Future},
        os::fd::IntoRawFd,
        task::Poll,
    };
    use tun2proxy::{ArgDns, ArgProxy, Args};

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| BridgeError::WorkerFailed)?;

    let result = runtime.block_on(async move {
        // AsyncFd registration in `create_as_async` requires an entered Tokio reactor. Duplicate
        // the service-owned fd so the TUN library can consume and close its own descriptor.
        let device_fd = tun_fd.try_clone().map_err(|_| BridgeError::WorkerFailed)?;
        let mut tun_config = tun::Configuration::default();
        tun_config
            .raw_fd(device_fd.into_raw_fd())
            .close_fd_on_drop(true);
        let device = tun::create_as_async(&tun_config).map_err(|_| BridgeError::WorkerFailed)?;

        let proxy_url = format!("socks5://{}", config.socks_addr);
        let proxy =
            ArgProxy::try_from(proxy_url.as_str()).map_err(|_| BridgeError::InvalidConfig)?;
        let mut args = Args::default();
        args.proxy = proxy;
        args.setup = false;
        // Preserve destination names through SOCKS so domain routing is shared with
        // desktop. The app UID is excluded by VpnService, so direct names resolve
        // on the physical network without recursively entering this TUN.
        args.dns = ArgDns::Virtual;
        args.dns_addr = config.dns_resolver;
        args.ipv6_enabled = config.ipv6_enabled;
        args.max_sessions = MAX_SESSIONS;
        args.mtu = config.mtu;
        args.exit_on_fatal_error = false;
        args.daemonize = false;

        let mut run = Box::pin(tun2proxy::run(device, config.mtu, args, cancel));
        let mut started = false;
        poll_fn(|context| {
            let result = run.as_mut().poll(context);
            if !started && matches!(result, Poll::Pending) {
                // tun2proxy has initialized its stack and yielded waiting for TUN packets.
                // This is an initialization signal, not an end-to-end packet-forwarding check.
                status.send_replace(Status::Running);
                started = true;
            }
            result
        })
        .await
        .map_err(|_| BridgeError::WorkerFailed)
    });
    // `tun2proxy::run` cancels its accept loop but does not own a handle for each spawned flow.
    // Drop the runtime synchronously so its async tasks and TUN-owning IpStack task have been
    // destroyed before this worker can report completion and release the service interface.
    // BridgeHandle's stop timeout retains this worker for retry if runtime teardown is delayed.
    drop(runtime);
    result.map_err(|_| BridgeError::WorkerFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;
    use tokio::time::sleep;

    #[cfg(unix)]
    #[test]
    fn async_fd_registration_requires_an_entered_tokio_runtime() {
        use std::{
            os::unix::net::UnixStream,
            panic::{catch_unwind, AssertUnwindSafe},
        };

        let (without_runtime, _peer) = UnixStream::pair().unwrap();
        without_runtime.set_nonblocking(true).unwrap();
        let rejected = catch_unwind(AssertUnwindSafe(|| {
            tokio::net::UnixStream::from_std(without_runtime)
        }));
        assert!(!rejected.is_ok_and(|result| result.is_ok()));

        let (with_runtime, _peer) = UnixStream::pair().unwrap();
        with_runtime.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let registered = runtime.block_on(async { tokio::net::UnixStream::from_std(with_runtime) });
        assert!(registered.is_ok());
    }

    fn config() -> Config {
        Config {
            socks_addr: "127.0.0.1:1080".parse().unwrap(),
            dns_resolver: "1.1.1.1".parse().unwrap(),
            ipv6_enabled: true,
            mtu: 1500,
        }
    }

    fn descriptor() -> (OwnedFd, std::os::unix::net::UnixStream) {
        use std::os::unix::net::UnixStream;
        let (stream, peer) = UnixStream::pair().unwrap();
        (stream.into(), peer)
    }

    #[test]
    fn validates_local_proxy_dns_mtu_and_dual_stack_floor() {
        assert!(config().validate().is_ok());
        let mut invalid = config();
        invalid.socks_addr = "0.0.0.0:1080".parse().unwrap();
        assert_eq!(invalid.validate(), Err(BridgeError::InvalidConfig));
        let mut invalid = config();
        invalid.socks_addr.set_port(0);
        assert_eq!(invalid.validate(), Err(BridgeError::InvalidConfig));
        let mut invalid = config();
        invalid.dns_resolver = "0.0.0.0".parse().unwrap();
        assert_eq!(invalid.validate(), Err(BridgeError::InvalidConfig));
        let mut invalid = config();
        invalid.mtu = 1200;
        assert_eq!(invalid.validate(), Err(BridgeError::InvalidConfig));
    }

    #[tokio::test]
    async fn stop_cancels_worker_and_releases_its_owned_descriptor() {
        use std::io::Read;

        let (fd, mut peer) = descriptor();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let mut handle = spawn_worker(fd, config(), |fd, _config, cancel, status| {
            status.send_replace(Status::Running);
            while !cancel.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(fd);
            Ok(3)
        })
        .unwrap();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();
        assert_eq!(handle.stop().await.unwrap(), 3);
        let mut byte = [0_u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    #[tokio::test]
    async fn stop_timeout_retains_worker_and_descriptor_for_retry() {
        use std::io::Read;

        let (fd, mut peer) = descriptor();
        peer.set_nonblocking(true).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut handle = spawn_worker(fd, config(), move |fd, _config, _cancel, status| {
            status.send_replace(Status::Running);
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(fd);
            Ok(9)
        })
        .unwrap();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();

        assert_eq!(
            handle.stop_with_timeout(Duration::from_millis(20)).await,
            Err(BridgeError::StopTimeout)
        );
        assert_eq!(handle.status(), Status::Stopping);
        assert!(!handle.is_joined());
        let mut byte = [0_u8; 1];
        assert!(matches!(
            peer.read(&mut byte),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));

        release_tx.send(()).unwrap();
        assert_eq!(
            handle
                .stop_with_timeout(Duration::from_secs(1))
                .await
                .unwrap(),
            9
        );
        assert!(handle.is_joined());
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    #[tokio::test]
    async fn worker_is_not_joined_while_runtime_task_still_owns_descriptor() {
        use std::io::Read;

        let (fd, mut peer) = descriptor();
        peer.set_nonblocking(true).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut handle = spawn_worker(fd, config(), move |fd, _config, _cancel, status| {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let task_fd = fd.try_clone().unwrap();
            let _task = runtime.spawn_blocking(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(task_fd);
            });
            status.send_replace(Status::Running);
            started_rx.recv().unwrap();
            drop(fd);

            // Runtime drop waits for the blocking task, which still owns a descriptor duplicate.
            drop(runtime);
            Ok(0)
        })
        .unwrap();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();

        assert_eq!(
            handle.stop_with_timeout(Duration::from_millis(20)).await,
            Err(BridgeError::StopTimeout)
        );
        assert!(!handle.is_joined());
        let mut byte = [0_u8; 1];
        assert!(matches!(
            peer.read(&mut byte),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));

        release_tx.send(()).unwrap();
        handle
            .stop_with_timeout(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(handle.is_joined());
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    #[tokio::test]
    async fn failed_worker_surfaces_failure_without_exposing_internal_error_text() {
        let (fd, _peer) = descriptor();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut handle = spawn_worker(fd, config(), move |_fd, _config, _cancel, status| {
            status.send_replace(Status::Running);
            // Ensure the caller observes the startup transition before the simulated failure.
            release_rx.recv().unwrap();
            Err(BridgeError::WorkerFailed)
        })
        .unwrap();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();
        let mut status = handle.status.clone();
        release_tx.send(()).unwrap();
        assert_eq!(handle.wait().await, Err(BridgeError::WorkerFailed));
        assert_eq!(*status.borrow_and_update(), Status::Failed);
    }

    fn failed_worker_fixture() -> (BridgeHandle, std::sync::mpsc::Sender<()>) {
        let (fd, _peer) = descriptor();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let handle = spawn_worker(fd, config(), move |_fd, _config, _cancel, status| {
            status.send_replace(Status::Running);
            release_rx.recv().unwrap();
            Err(BridgeError::WorkerFailed)
        })
        .unwrap();
        (handle, release_tx)
    }

    async fn wait_for_failed(status: &mut watch::Receiver<Status>) {
        while *status.borrow_and_update() != Status::Failed {
            status.changed().await.unwrap();
        }
    }

    #[tokio::test]
    async fn stop_preserves_failure_published_before_shutdown() {
        let (mut handle, release) = failed_worker_fixture();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();
        let mut observer = handle.status.clone();
        release.send(()).unwrap();
        wait_for_failed(&mut observer).await;

        assert_eq!(handle.stop().await, Err(BridgeError::WorkerFailed));
        assert_eq!(*observer.borrow(), Status::Failed);
    }

    #[tokio::test]
    async fn drop_preserves_failure_published_before_drop() {
        let (mut handle, release) = failed_worker_fixture();
        handle.wait_running(Duration::from_secs(1)).await.unwrap();
        let mut observer = handle.status.clone();
        release.send(()).unwrap();
        wait_for_failed(&mut observer).await;

        drop(handle);
        assert_eq!(*observer.borrow(), Status::Failed);
    }

    #[tokio::test]
    async fn drop_signals_cancellation_and_worker_terminates() {
        let (fd, _peer) = descriptor();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let handle = spawn_worker(fd, config(), move |_fd, _config, cancel, status| {
            status.send_replace(Status::Running);
            while !cancel.is_cancelled() {
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = finished_tx.send(());
            Ok(0)
        })
        .unwrap();
        drop(handle);
        tokio::task::spawn_blocking(move || finished_rx.recv_timeout(Duration::from_secs(1)))
            .await
            .unwrap()
            .unwrap();
        sleep(Duration::from_millis(10)).await;
    }
}
