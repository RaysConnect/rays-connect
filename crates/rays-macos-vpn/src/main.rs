mod install;

use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

use clap::{Args, Parser, Subcommand};
use rays_macos_vpn::{snapshot_system, Config, RoutePlan, DEFAULT_MTU};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(about = "Standalone macOS TUN route planner and local helper")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Read current routes and print a plan without changing the machine.
    Plan(PlanArgs),
    /// Start the root helper only when the current plan matches an explicitly approved digest.
    Run(RunArgs),
    /// Install the bundled helper and launch the approved VPN session through launchd.
    Install(RunArgs),
    /// Reconcile a crash-left route journal before creating a fresh read-only plan.
    Recover(RecoverArgs),
}

#[derive(Debug, Args)]
struct RecoverArgs {
    #[arg(long)]
    ui_uid: u32,
    #[arg(long)]
    ui_gid: u32,
}

#[derive(Clone, Debug, Args)]
struct PlanArgs {
    #[arg(long, default_value = "127.0.0.1:1080")]
    socks: SocketAddr,
    #[arg(long)]
    dns: IpAddr,
    #[arg(long = "ingress-peer", required = true, num_args = 1..=16)]
    ingress_peers: Vec<IpAddr>,
    /// Explicit non-default IP/CIDR destinations routed over the physical interface.
    #[arg(long = "direct-route", value_parser = parse_direct_route)]
    direct_routes: Vec<IpNet>,
    /// Preserve hostnames through synthetic DNS so the SOCKS session can apply domain rules.
    #[arg(long, default_value_t = false, action = clap::ArgAction::Set)]
    virtual_dns: bool,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    ipv6: bool,
    #[arg(long, default_value_t = DEFAULT_MTU)]
    mtu: u16,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(flatten)]
    plan: PlanArgs,
    /// SHA-256 printed by `plan`; the helper re-snapshots and rejects stale plans.
    #[arg(long)]
    approved_digest: String,
    /// Numeric UID of the local app allowed to inspect and stop this helper.
    #[arg(long)]
    ui_uid: u32,
    /// Dedicated group used only to traverse the fixed control-socket directory.
    #[arg(long)]
    ui_gid: u32,
    /// App process whose exit automatically restores routes and DNS.
    #[arg(long)]
    ui_pid: u32,
    /// Installer-captured process birth time prevents PID reuse during launch.
    #[arg(long, hide = true)]
    ui_start: Option<u64>,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Plan(args) => print_plan(config(args)?),
        Command::Run(args) => run_helper(args),
        Command::Install(args) => {
            let result = install::install(args);
            if let Err(error) = &result {
                println!("RAYS_SETUP_ERROR: {error}");
            }
            result
        }
        Command::Recover(args) => {
            let result = recover_helper(args);
            if let Err(error) = &result {
                println!("RAYS_SETUP_ERROR: {error}");
            }
            result
        }
    }
}

#[cfg(target_os = "macos")]
fn recover_helper(args: RecoverArgs) -> anyhow::Result<()> {
    use rays_macos_vpn::{
        ipc::{remove_stale_socket_under_singleton_lock, ControlServer},
        route_apply::{self, MacRouteBackend},
        session::{prepare_control_parent, HelperLock, CONTROL_PATH, JOURNAL_PATH, LOCK_PATH},
    };
    use std::{
        path::Path,
        thread,
        time::{Duration, Instant},
    };

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("recovery requires administrator privileges");
    }
    let _lock = HelperLock::acquire(Path::new(LOCK_PATH))?;
    if Path::new(JOURNAL_PATH).exists() {
        route_apply::cleanup(Path::new(JOURNAL_PATH), &mut MacRouteBackend)?;
    }
    prepare_control_parent(Path::new(CONTROL_PATH), args.ui_gid)?;
    remove_stale_socket_under_singleton_lock(&_lock, CONTROL_PATH, args.ui_uid, Some(args.ui_gid))?;
    let server = ControlServer::bind_root(CONTROL_PATH, args.ui_uid, Some(args.ui_gid))?;
    println!("Owned route and DNS state recovered");
    let status_until = Instant::now() + Duration::from_secs(30);
    let acknowledged = std::cell::Cell::new(None::<Instant>);
    while Instant::now() < status_until
        && acknowledged
            .get()
            .is_none_or(|time| time.elapsed() <= Duration::from_millis(500))
    {
        server.try_serve_one(stopped_receipt_status, || {
            acknowledged.set(Some(Instant::now()));
            Ok::<(), &'static str>(())
        })?;
        thread::sleep(Duration::from_millis(20));
    }
    eprintln!(
        "Owned route and DNS state recovered; stopped status was available for 30 seconds. Generate a fresh read-only plan before starting."
    );
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn recover_helper(_args: RecoverArgs) -> anyhow::Result<()> {
    anyhow::bail!("the privileged TUN helper is supported only on macOS")
}

fn config(args: PlanArgs) -> anyhow::Result<Config> {
    let config = Config {
        socks_addr: args.socks,
        dns_resolver: args.dns,
        ingress_peers: args.ingress_peers,
        direct_routes: args.direct_routes,
        virtual_dns: args.virtual_dns,
        ipv6_enabled: args.ipv6,
        mtu: args.mtu,
    };
    config.validate()?;
    Ok(config)
}

fn parse_direct_route(value: &str) -> Result<IpNet, String> {
    let route: IpNet = if let Ok(network) = value.parse() {
        network
    } else if let Ok(address) = value.parse::<IpAddr>() {
        IpNet::new(address, if address.is_ipv4() { 32 } else { 128 })
            .map_err(|_| "invalid direct IP route".to_owned())?
    } else {
        return Err("invalid direct route; use an IP address or CIDR".to_owned());
    };
    if route.prefix_len() == 0 {
        return Err("default-route bypass is not allowed".to_owned());
    }
    if route.trunc() != route || route.addr().is_multicast() || route.addr().is_unspecified() {
        return Err("direct route must be a canonical unicast IP/CIDR".to_owned());
    }
    Ok(route)
}

fn print_plan(config: Config) -> anyhow::Result<()> {
    let snapshot = snapshot_system()?;
    let plan = RoutePlan::create(&config, &snapshot)?;
    let digest = plan.digest()?;
    println!(
        "{}",
        serde_json::to_string_pretty(&PlanOutput {
            plan: &plan,
            plan_sha256: &digest,
        })?
    );
    eprintln!("Read-only plan generated; sha256={digest}. No route or DNS setting was changed.");
    Ok(())
}

#[derive(Serialize)]
struct PlanOutput<'a> {
    plan: &'a RoutePlan,
    plan_sha256: &'a str,
}

#[cfg(target_os = "macos")]
fn run_helper(args: RunArgs) -> anyhow::Result<()> {
    use rays_macos_vpn::{
        ipc::{
            remove_stale_socket_under_singleton_lock, ControlServer, ControlStatus, HelperState,
        },
        session::{prepare_control_parent, HelperLock, MacTunnelSession, CONTROL_PATH, LOCK_PATH},
    };
    use std::{
        path::Path,
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::Duration,
    };
    use tokio::{
        sync::{mpsc, oneshot},
        time::interval,
    };

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("helper requires administrator privileges");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let helper_lock = HelperLock::acquire(Path::new(LOCK_PATH))?;
        prepare_control_parent(Path::new(CONTROL_PATH), args.ui_gid)?;
        remove_stale_socket_under_singleton_lock(
            &helper_lock,
            CONTROL_PATH,
            args.ui_uid,
            Some(args.ui_gid),
        )?;
        let server = ControlServer::bind_root(CONTROL_PATH, args.ui_uid, Some(args.ui_gid))?;
        let mut owner = rays_macos_vpn::watchdog::ProcessWatch::new(args.ui_pid, args.ui_uid, args.ui_start)?;
        let mut session = match MacTunnelSession::start_approved_with_lock(
            config(args.plan)?, &args.approved_digest, helper_lock,
        ).await {
            Ok(session) => session,
            Err(error) => {
                write_startup_error(&error.to_string(), args.ui_gid)?;
                let stopped = std::cell::Cell::new(false);
                loop {
                    server.try_serve_one(
                        || ControlStatus {state: if stopped.get() { HelperState::Stopped } else { HelperState::Failed }, interface: None},
                        || {
                            use rays_macos_vpn::{route_apply::{self, MacRouteBackend}, session::JOURNAL_PATH};
                            if Path::new(JOURNAL_PATH).exists() { route_apply::cleanup(Path::new(JOURNAL_PATH), &mut MacRouteBackend).map_err(|error|error.to_string())?; }
                            stopped.set(true);
                            Ok::<(), String>(())
                        },
                    )?;
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        let _ = std::fs::remove_file("/var/run/rays-macos-vpn-control/startup-error");

        let status = Arc::new(Mutex::new(ControlStatus {
            state: HelperState::Running,
            interface: Some(session.interface.clone()),
        }));
        let stopping = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = mpsc::unbounded_channel::<oneshot::Sender<Result<(), String>>>();
        let ipc_status = Arc::clone(&status);
        let ipc_stopping = Arc::clone(&stopping);
        let ipc_thread = std::thread::Builder::new()
            .name("rays-vpn-control".to_owned())
            .spawn(move || {
                while !ipc_stopping.load(Ordering::Acquire) && server.try_serve_one(
                    || ipc_status.lock().map(|state| state.clone()).unwrap_or(ControlStatus {
                        state: HelperState::Failed,
                        interface: None,
                    }),
                    || {
                        let (reply, response) = oneshot::channel();
                        stop_tx.send(reply).map_err(|_| "helper stopping".to_owned())?;
                        response.blocking_recv().map_err(|_| "helper stopping".to_owned())?
                    },
                ).is_ok() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            })?;

        let mut poll = interval(Duration::from_millis(100));
        let mut terminate = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )?;
        let mut signal_received = false;
        let mut unexpected_worker_exit = false;
        let mut owner_disappeared = false;
        loop {
            tokio::select! {
                request = stop_rx.recv() => {
                    let Some(request) = request else { break; };
                    if let Ok(mut current) = status.lock() { current.state = HelperState::Stopping; }
                    let result = session.stop().await.map_err(|error| error.to_string());
                    if let Ok(mut current) = status.lock() {
                        record_cleanup_status(&mut current, result.is_ok(), true, &session.interface);
                    }
                    let _ = request.send(result);
                }
                _ = poll.tick() => {
                    // Errors conservatively trigger cleanup; keep retrying incomplete journals.
                    if !owner_disappeared { owner_disappeared = owner.exited().unwrap_or(true); }
                    if !unexpected_worker_exit && session.worker_finished() {
                        unexpected_worker_exit = true;
                    }
                    if (unexpected_worker_exit || owner_disappeared) && !session.is_stopped() {
                        if let Ok(mut current) = status.lock() {
                            current.state = HelperState::Stopping;
                        }
                        let cleanup = session.stop().await.is_ok();
                        if let Ok(mut current) = status.lock() {
                            record_cleanup_status(&mut current, cleanup, owner_disappeared, &session.interface);
                        }
                    }
                }
                _ = tokio::signal::ctrl_c(), if !signal_received => {
                    if session.is_stopped() { break; }
                    signal_received = true;
                    if let Ok(mut current) = status.lock() { current.state = HelperState::Stopping; }
                    if session.stop().await.is_ok() {
                        if let Ok(mut current) = status.lock() {
                            record_cleanup_status(&mut current, true, true, &session.interface);
                        }
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        break;
                    }
                    if let Ok(mut current) = status.lock() {
                        record_cleanup_status(&mut current, false, true, &session.interface);
                    }
                }
                _ = terminate.recv(), if !signal_received => {
                    if session.is_stopped() { break; }
                    signal_received = true;
                    if let Ok(mut current) = status.lock() { current.state = HelperState::Stopping; }
                    if session.stop().await.is_ok() {
                        if let Ok(mut current) = status.lock() {
                            record_cleanup_status(&mut current, true, true, &session.interface);
                        }
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        break;
                    }
                    if let Ok(mut current) = status.lock() {
                        record_cleanup_status(&mut current, false, true, &session.interface);
                    }
                }
            }
        }
        drop(stop_rx);
        stopping.store(true, Ordering::Release);
        let _ = tokio::task::spawn_blocking(move || ipc_thread.join()).await;
        Ok::<(), anyhow::Error>(())
    })
}

#[cfg(target_os = "macos")]
fn write_startup_error(message: &str, gid: u32) -> anyhow::Result<()> {
    use std::{
        fs::OpenOptions,
        io::Write,
        os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    };
    let path = format!(
        "/var/run/rays-macos-vpn-control/startup-error-{}",
        std::process::id()
    );
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    anyhow::ensure!(
        unsafe { libc::fchown(file.as_raw_fd(), 0, gid) } == 0,
        "error receipt ownership failed"
    );
    file.write_all(message.chars().take(1024).collect::<String>().as_bytes())?;
    file.sync_all()?;
    std::fs::rename(path, "/var/run/rays-macos-vpn-control/startup-error")?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn record_cleanup_status(
    status: &mut rays_macos_vpn::ipc::ControlStatus,
    cleanup_succeeded: bool,
    user_requested_stop: bool,
    interface: &str,
) {
    use rays_macos_vpn::ipc::HelperState;
    if cleanup_succeeded {
        status.state = if user_requested_stop {
            HelperState::Stopped
        } else {
            HelperState::Failed
        };
        status.interface = None;
    } else {
        status.state = HelperState::Failed;
        status.interface = Some(interface.to_owned());
    }
}

#[cfg(target_os = "macos")]
fn stopped_receipt_status() -> rays_macos_vpn::ipc::ControlStatus {
    rays_macos_vpn::ipc::ControlStatus {
        state: rays_macos_vpn::ipc::HelperState::Stopped,
        interface: None,
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::record_cleanup_status;
    use rays_macos_vpn::ipc::{ControlStatus, HelperState};

    #[test]
    fn installation_refuses_unprivileged_execution_before_changing_any_file() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let args = super::RunArgs {
            plan: super::PlanArgs {
                socks: "127.0.0.1:1080".parse().unwrap(),
                dns: "1.1.1.1".parse().unwrap(),
                ingress_peers: vec!["192.0.2.1".parse().unwrap()],
                direct_routes: Vec::new(),
                virtual_dns: false,
                ipv6: true,
                mtu: super::DEFAULT_MTU,
            },
            approved_digest: "a".repeat(64),
            ui_uid: 503,
            ui_gid: 20,
            ui_pid: std::process::id(),
            ui_start: None,
        };
        assert!(super::install::install(args)
            .unwrap_err()
            .to_string()
            .contains("administrator authorization"));
    }

    #[test]
    fn successful_stop_clears_the_interface() {
        let mut status = ControlStatus {
            state: HelperState::Stopping,
            interface: Some("utun7".into()),
        };
        record_cleanup_status(&mut status, true, true, "utun7");
        assert_eq!(status.state, HelperState::Stopped);
        assert_eq!(status.interface, None);
    }

    #[test]
    fn unexpected_worker_exit_is_failed_even_after_clean_route_restore() {
        let mut status = ControlStatus {
            state: HelperState::Stopping,
            interface: Some("utun7".into()),
        };
        record_cleanup_status(&mut status, true, false, "utun7");
        assert_eq!(status.state, HelperState::Failed);
        assert_eq!(status.interface, None);
    }

    #[test]
    fn failed_cleanup_retains_interface_for_recovery_status() {
        let mut status = ControlStatus {
            state: HelperState::Stopping,
            interface: None,
        };
        record_cleanup_status(&mut status, false, true, "utun7");
        assert_eq!(status.state, HelperState::Failed);
        assert_eq!(status.interface.as_deref(), Some("utun7"));
    }

    #[test]
    fn successful_recovery_exposes_only_a_stopped_receipt() {
        let status = super::stopped_receipt_status();
        assert_eq!(status.state, HelperState::Stopped);
        assert_eq!(status.interface, None);
        assert!(status.validate().is_ok());
    }
}

#[cfg(test)]
mod direct_route_tests {
    use super::parse_direct_route;

    #[test]
    fn helper_cli_accepts_unicast_routes_and_rejects_default_or_noncanonical_routes() {
        assert_eq!(
            parse_direct_route("192.0.2.0/24").unwrap().to_string(),
            "192.0.2.0/24"
        );
        assert_eq!(
            parse_direct_route("2001:db8::1").unwrap().to_string(),
            "2001:db8::1/128"
        );
        assert!(parse_direct_route("0.0.0.0/0")
            .unwrap_err()
            .contains("default-route"));
        assert!(parse_direct_route("192.0.2.1/24").is_err());
    }
}

#[cfg(not(target_os = "macos"))]
fn run_helper(_args: RunArgs) -> anyhow::Result<()> {
    anyhow::bail!("the privileged TUN helper is supported only on macOS")
}
