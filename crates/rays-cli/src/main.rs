use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use rays_network::{crypto, registry, Endpoint, Profile};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
mod managed_ingress;
#[derive(Parser)]
#[command(
    name = "rays-connect",
    version,
    about = "Rays Connect Rust server and client"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // One CLI parse per process.
enum Command {
    Keygen {
        #[arg(long)]
        output: PathBuf,
    },
    Backup {
        #[arg(long, default_value = "rays-state")]
        state_dir: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    TuneDiagnose,
    TunePlan {
        #[arg(long)]
        output: PathBuf,
    },
    TuneApply {
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        checkpoint: PathBuf,
    },
    TuneRollback {
        #[arg(long)]
        checkpoint: PathBuf,
    },
    Connector {
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        token_file: PathBuf,
    },
    Server {
        /// Admission cap; choose from measured RAM/CPU/file-descriptor budgets.
        #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
        max_carriers: u32,
        /// Retained-flow cap; each flow has a bounded replay budget.
        #[arg(long, default_value_t = 8192, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
        max_flows: u32,
        #[arg(long, requires_all = ["native_cert_der", "native_key_der"])]
        tls_listen: Option<SocketAddr>,
        /// Permit tunnel-only listeners to bind to public interfaces.
        #[arg(long)]
        enable_direct: bool,
        /// Disable legacy TLS 1.2 on the direct TLS listener.
        #[arg(long, requires_all = ["enable_direct", "tls_listen"])]
        tls13_only: bool,
        /// Repeat to offer a second raw TCP endpoint.
        #[arg(long, requires = "enable_direct")]
        tcp_listen: Vec<SocketAddr>,
        #[arg(long, requires = "enable_direct")]
        smtp_listen: Option<SocketAddr>,
        /// Direct HTTP/1.1 and cleartext HTTP/2 on a tunnel-only listener.
        #[arg(long, requires = "enable_direct")]
        http_listen: Option<SocketAddr>,
        #[arg(long, requires_all = ["enable_direct", "native_cert_der", "native_key_der"])]
        http3_listen: Option<SocketAddr>,
        /// Advertise the direct tunnel listeners at this IP in signed client policy.
        #[arg(long, requires = "enable_direct")]
        direct_public_ip: Option<std::net::IpAddr>,
        #[arg(long, requires_all = ["native_cert_der", "native_key_der"])]
        quic_listen: Option<SocketAddr>,
        #[arg(long, requires = "native_key_der")]
        native_cert_der: Option<PathBuf>,
        #[arg(long, requires = "native_cert_der")]
        native_key_der: Option<PathBuf>,
        #[arg(long = "public-origin")]
        extra_public_origins: Vec<String>,
        /// Loopback SOCKS5 gateway. Repeat for up to eight checked routes.
        #[arg(long)]
        egress_socks: Vec<SocketAddr>,
        /// Private JSON file with username and password for the local SOCKS gateways.
        #[arg(long, requires = "egress_socks")]
        egress_auth_file: Option<PathBuf>,
        /// Require a successful small HTTPS response through each eligible gateway.
        #[arg(long, requires = "egress_socks")]
        egress_check_url: Option<String>,
        /// A second IP check host if the primary is unreachable, rate limited or returns 5xx.
        #[arg(long, requires = "egress_expect_ip")]
        egress_check_fallback_url: Option<String>,
        /// Require the HTTPS response to be this IP address.
        #[arg(long, requires = "egress_check_url")]
        egress_expect_ip: Option<std::net::IpAddr>,
        /// Resolve target names via HTTPS through the selected gateway.
        #[arg(long, requires = "egress_socks")]
        egress_doh: Option<String>,
        /// Allow SOCKS5 UDP ASSOCIATE through the selected gateway.
        #[arg(long, requires = "egress_socks")]
        egress_udp: bool,
        #[arg(long, default_value = "127.0.0.1:8765")]
        listen: SocketAddr,
        #[arg(long, default_value = "rays-state")]
        state_dir: PathBuf,
        #[arg(long)]
        web_dir: Option<PathBuf>,
        #[arg(long, env = "RAYS_PUBLIC_BASE")]
        public_base: Option<String>,
        /// Private service-owned configuration for automatic Cloudflare DNS and ingress.
        #[arg(long, env = "RAYS_CLOUDFLARE_CONFIG")]
        cloudflare_config: Option<PathBuf>,
        #[arg(long, hide = true)]
        allow_private_targets: bool,
    },
    Enroll {
        #[arg(long)]
        base: String,
        #[arg(long)]
        server_public_key: String,
        #[arg(long, allow_hyphen_values = true)]
        policy_public_key: Option<String>,
        #[arg(long, default_value = "Rays Connect")]
        name: String,
        #[arg(long)]
        output: PathBuf,
    },
    Client {
        #[arg(long, required_unless_present = "catalog", conflicts_with = "catalog")]
        profile: Option<PathBuf>,
        #[arg(long, required_unless_present = "profile", conflicts_with = "profile")]
        catalog: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
    },
    /// Test authenticated transports, optionally verifying HTTPS through the exit.
    Probe {
        #[arg(long)]
        profile: PathBuf,
        /// Explicitly test other approved endpoints even when a manual pin is set.
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=8))]
        samples: u8,
        #[arg(long, default_value_t = 8000, value_parser = clap::value_parser!(u64).range(100..=20000))]
        timeout_ms: u64,
        /// Optional small HTTPS response (4 KiB maximum). Follows no redirects.
        #[arg(long)]
        check_url: Option<String>,
        /// Require the HTTPS response to contain exactly this IP address.
        #[arg(long, requires = "check_url")]
        expect_exit_ip: Option<std::net::IpAddr>,
        /// Optional HTTPS download through each passing endpoint, one at a time.
        #[arg(long, requires = "download_bytes")]
        download_url: Option<String>,
        /// Expected exact download size per endpoint, from 64 KiB to 4 MiB.
        #[arg(long, requires = "download_url", value_parser = clap::value_parser!(u32).range(65536..=4194304))]
        download_bytes: Option<u32>,
        /// Save the winning endpoint as a strict manual pin. Default is report only.
        #[arg(long, conflicts_with_all = ["select", "auto"])]
        apply: bool,
        /// Test all approved endpoints and pin this specific ID only if it passes.
        #[arg(long, value_name = "ENDPOINT_ID", conflicts_with = "auto")]
        select: Option<String>,
        /// Test all approved endpoints and restore automatic selection if any passes.
        #[arg(long)]
        auto: bool,
        /// Print a human-readable report instead of JSON.
        #[arg(long)]
        table: bool,
    },
    Relay {
        #[arg(long, default_value = "127.0.0.1:8767")]
        listen: SocketAddr,
        #[arg(long)]
        upstream: PathBuf,
        #[arg(long)]
        ingress_token_file: PathBuf,
    },
    CloudflarePlan {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        zone_id: String,
        #[arg(long)]
        hostname: String,
        #[arg(long, default_value = "http://127.0.0.1:8765")]
        upstream: String,
        #[arg(long)]
        output: PathBuf,
    },
    CloudflareApply {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        zone_id: String,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long)]
        connector_token_file: PathBuf,
    },
    Protocols,
}
#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Connector { binary, token_file } => {
            use rays_runtime::connector::{
                CloudflaredConnector, ConnectorOptions, ConnectorStatus,
            };
            let mut connector = CloudflaredConnector::start(ConnectorOptions {
                binary_path: binary,
                token_file,
                metrics_port: None,
            })
            .await?;
            let shutdown = shutdown_signal();
            tokio::pin!(shutdown);
            tokio::select! {
                ready = connector.wait_ready(std::time::Duration::from_secs(30)) => {
                    if let Err(error) = ready { connector.stop().await?; return Err(error.into()); }
                },
                _ = &mut shutdown => { connector.stop().await?; return Ok(()); }
            }
            eprintln!("Cloudflare connector verified ready");
            let mut check = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = &mut shutdown => { connector.stop().await?; break; },
                    _ = check.tick() => {
                        if let ConnectorStatus::Exited { .. } = connector.status() {
                            connector.stop().await?;
                            anyhow::bail!("Cloudflare connector exited");
                        }
                    }
                }
            }
        }
        Command::Backup { state_dir, output } => {
            let database = state_dir.join("control.db");
            ensure!(database.is_file(), "existing control database required");
            check_private_destination(&database)?;
            check_private_destination(&output)?;
            let saved = output.clone();
            tokio::task::spawn_blocking(move || {
                rays_control::ControlStore::open(database)?.backup_to(output)
            })
            .await??;
            println!(
                "{}",
                serde_json::json!({"database_backup": saved, "keys_included": false})
            );
        }
        Command::TuneDiagnose => {
            let diagnostics = rays_runtime::tuning::Diagnostics::read()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "tcp_mtu_probing": diagnostics.tcp_mtu_probing,
                    "somaxconn": diagnostics.somaxconn,
                }))?
            );
        }
        Command::TunePlan { output } => {
            let diagnostics = rays_runtime::tuning::Diagnostics::read()?;
            let plan = rays_runtime::tuning::Plan::conservative(&diagnostics);
            let bytes = plan.to_json()?;
            write_secret(&output, bytes.as_bytes())?;
            println!(
                "{}",
                serde_json::json!({"plan": output, "changes": plan.changes.len()})
            );
        }
        Command::TuneApply { plan, checkpoint } => {
            let input = String::from_utf8(read_bounded_bytes(&plan, 16 * 1024)?)?;
            let plan = rays_runtime::tuning::Plan::from_json(&input)?;
            rays_runtime::tuning::apply(&plan, &checkpoint)?;
            println!(
                "{}",
                serde_json::json!({"applied": plan.changes.len(), "checkpoint": checkpoint})
            );
        }
        Command::TuneRollback { checkpoint } => {
            rays_runtime::tuning::rollback(&checkpoint)?;
            println!("{}", serde_json::json!({"rolled_back": checkpoint}));
        }
        Command::Keygen { output } => {
            let (private, public) = crypto::keypair()?;
            write_secret(&output, private.as_bytes())?;
            println!("{public}");
        }
        Command::Protocols => println!("{}", serde_json::to_string_pretty(&registry::catalog())?),
        Command::Probe {
            profile: path,
            all,
            samples,
            timeout_ms,
            check_url,
            expect_exit_ip,
            download_url,
            download_bytes,
            apply,
            select,
            auto,
            table,
        } => {
            use rays_network::{
                client::{probe_transports, ProbeOptions},
                health::ExitCheck,
            };
            let check = check_url
                .as_deref()
                .map(|url| ExitCheck::new(url, expect_exit_ip))
                .transpose()?;
            let original = Zeroizing::new(read_private_file(&path, 64 * 1024)?);
            let mut profile = Profile::parse(&original)?;
            // Explicit replacement can recover from a retired manual choice.
            // Do not write the replacement until it has passed every check.
            if auto || select.is_some() {
                profile.manual_endpoint = None;
            }
            let mut profile = profile.refresh_policy().await?;
            if let Some(id) = &select {
                ensure!(
                    profile.endpoints.iter().any(|e| &e.id == id),
                    "unknown endpoint ID"
                );
            }
            let options = ProbeOptions {
                all: all || auto || select.is_some(),
                samples,
                timeout: std::time::Duration::from_millis(timeout_ms),
                check,
                download: download_url.zip(download_bytes.map(|n| n as usize)),
            };
            let mut report = tokio::select! {
                result = probe_transports(&profile, options) => result?,
                _ = shutdown_signal() => anyhow::bail!("transport test cancelled"),
            };
            if let Some(id) = &select {
                report.selected = report
                    .measurements
                    .iter()
                    .find(|row| row.id == *id && row.failure.is_none())
                    .map(|row| row.id.clone());
            }
            if table {
                print_probe_table(&report);
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            let change = apply || auto || select.is_some();
            if change {
                ensure!(
                    report.selected.is_some(),
                    "requested selection failed checks, profile unchanged"
                );
                profile.manual_endpoint = if auto { None } else { report.selected.clone() };
            }
            if profile.policy.is_some() || change {
                ensure!(
                    read_private_file(&path, 64 * 1024)? == *original,
                    "profile changed during probe"
                );
                let bytes = Zeroizing::new(serde_json::to_vec_pretty(&profile)?);
                ensure!(bytes.len() <= 64 * 1024, "refreshed profile too large");
                replace_private_file(&path, &bytes)?;
            }
            if table && change {
                println!(
                    "Saved selection  {}",
                    profile.manual_endpoint.as_deref().unwrap_or("Automatic")
                );
            }
            ensure!(
                report.selected.is_some(),
                "no transport passed the requested checks"
            );
        }
        Command::Relay {
            listen,
            upstream,
            ingress_token_file,
        } => {
            ensure!(
                listen.ip().is_loopback(),
                "relay HTTP listener must be loopback behind protected ingress"
            );
            let endpoint: Endpoint =
                serde_json::from_str(&read_private_file(&upstream, 64 * 1024)?)?;
            let token = read_private_file(&ingress_token_file, 512)?
                .trim()
                .to_owned();
            let relay = rays_network::relay::Relay::new(rays_network::relay::Config {
                upstream: endpoint,
                ingress_token: token,
            })?;
            let listener = tokio::net::TcpListener::bind(listen).await?;
            let stopping = relay.clone();
            eprintln!("Rays Connect relay origin listening on {listen}");
            axum::serve(
                rays_network::carrier::http_listener(listener),
                relay.router(),
            )
            .with_graceful_shutdown(async move {
                shutdown_signal().await;
                stopping.shutdown();
            })
            .await?;
        }
        Command::CloudflarePlan {
            account_id,
            zone_id,
            hostname,
            upstream,
            output,
        } => {
            let api = cloudflare_api(account_id, zone_id)?;
            let plan = api.inspect(&hostname, &upstream).await?;
            write_secret(&output, &serde_json::to_vec_pretty(&plan)?)?;
            println!(
                "{}",
                serde_json::json!({"hostname":plan.hostname(),"upstream":plan.upstream(),"tunnel_name":plan.tunnel_name(),"plan":output})
            );
        }
        Command::CloudflareApply {
            account_id,
            zone_id,
            plan,
            connector_token_file,
        } => {
            let api = cloudflare_api(account_id, zone_id)?;
            let mut intent: rays_control::cloudflare::CloudflarePlan =
                serde_json::from_str(&read_private_file(&plan, 64 * 1024)?)?;
            // Check destination before changing cloud resources. Never overwrite a symlink.
            check_private_destination(&connector_token_file)?;
            let result = api
                .apply_with_checkpoint(&mut intent, |checkpoint| {
                    let bytes = serde_json::to_vec_pretty(checkpoint)
                        .map_err(|_| rays_control::cloudflare::CloudflareError::InvalidInput)?;
                    replace_private_file(&plan, &bytes)
                        .map_err(|_| rays_control::cloudflare::CloudflareError::Checkpoint)
                })
                .await?;
            replace_private_file(
                &connector_token_file,
                result.connector_token.expose_secret().as_bytes(),
            )?;
            println!(
                "{}",
                serde_json::json!({"hostname":result.hostname,"tunnel_id":result.tunnel_id,"dns_target":result.dns_target,"connector_token_file":connector_token_file})
            );
        }
        Command::Client {
            profile,
            catalog,
            listen,
        } => {
            let (p, destination, collection) = if let Some(path) = catalog {
                let catalog =
                    rays_network::catalog::Catalog::parse(&read_private_file(&path, 1024 * 1024)?)?;
                let selected = tokio::select! {
                    result = catalog.choose_server() => result?,
                    _ = shutdown_signal() => return Ok(()),
                };
                eprintln!(
                    "Selected server {} (authenticated probe {} ms)",
                    selected.id,
                    selected.latency.as_millis()
                );
                (selected.profile, path, Some((catalog, selected.id)))
            } else {
                let path = profile.context("profile or catalog is required")?;
                (
                    Profile::parse(&read_private_file(&path, 128 * 1024)?)?,
                    path,
                    None,
                )
            };
            let p = if p.policy.is_some() && p.ensure_policy_current().is_err() {
                tokio::select! {
                    result = p.refresh_policy() => result?,
                    _ = shutdown_signal() => return Ok(()),
                }
            } else {
                p
            };
            let collection = std::sync::Mutex::new(collection);
            let handle = tokio::select! {
                _ = shutdown_signal() => return Ok(()),
                started = rays_network::client::start_with_checkpoint(p, listen, move |verified| {
                    let mut collection = collection.lock().map_err(|_| anyhow::anyhow!("catalog state unavailable"))?;
                    let bytes = if let Some((catalog, selected_id)) = &mut *collection {
                        let entry = catalog.servers.iter_mut().find(|entry| entry.id == *selected_id)
                            .context("selected server missing")?;
                        entry.profile = verified.clone();
                        serde_json::to_vec_pretty(catalog)?
                    } else {
                        serde_json::to_vec_pretty(verified)?
                    };
                    replace_private_file(&destination, &bytes)
                }) => started?,
            };
            let cancel = handle.cancel.clone();
            eprintln!("Rays Connect SOCKS mode on {listen}");
            if std::env::var_os("RAYS_TRANSPORT_DIAGNOSTICS").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                let stopped = handle.cancel.clone();
                tokio::spawn(async move {
                    let mut previous = Vec::new();
                    let mut ticks = tokio::time::interval(std::time::Duration::from_secs(5));
                    loop {
                        tokio::select! { _ = stopped.cancelled() => break, _ = ticks.tick() => {} }
                        let events = rays_network::diagnostics::snapshot();
                        let current: Vec<_> = events
                            .iter()
                            .map(|e| (e.elapsed_ms, e.carrier, e.kind))
                            .collect();
                        for event in &current {
                            if !previous.contains(event) {
                                eprintln!(
                                    "transport elapsed_ms={} carrier={} event={}",
                                    event.0, event.1, event.2
                                );
                            }
                        }
                        previous = current;
                    }
                });
            }
            let wait = handle.wait();
            tokio::pin!(wait);
            tokio::select! {
                result = &mut wait => result?,
                _ = shutdown_signal() => { cancel.cancel(); wait.await?; }
            }
        }
        Command::Enroll {
            base,
            server_public_key,
            policy_public_key,
            name,
            output,
        } => {
            let mut token = Zeroizing::new(
                std::env::var("RAYS_ENROLLMENT_TOKEN")
                    .context("set RAYS_ENROLLMENT_TOKEN using your secret manager")?,
            );
            let config = rays_network::enrollment::EnrollmentConfig {
                control_base: base,
                one_time_token: std::mem::take(&mut *token),
                server_public_key,
                policy_public_key,
                name,
            };
            enroll_to_path(config, &output).await?;
            eprintln!("Enrolled profile written to {}", output.display());
        }
        Command::Server {
            max_carriers,
            max_flows,
            tls_listen,
            quic_listen,
            enable_direct,
            tls13_only,
            tcp_listen,
            smtp_listen,
            http_listen,
            http3_listen,
            direct_public_ip,
            native_cert_der,
            native_key_der,
            mut extra_public_origins,
            egress_socks,
            egress_auth_file,
            egress_check_url,
            egress_check_fallback_url,
            egress_expect_ip,
            egress_doh,
            egress_udp,
            listen,
            state_dir,
            web_dir,
            public_base,
            cloudflare_config,
            allow_private_targets,
        } => {
            let gateways = if egress_socks.is_empty() {
                None
            } else {
                let config = rays_network::egress::GatewayConfig {
                    gateways: egress_socks,
                    auth: egress_auth_file
                        .as_deref()
                        .map(|path| {
                            let input = Zeroizing::new(read_private_file(path, 2048)?);
                            rays_network::egress::GatewayAuth::parse(&input)
                        })
                        .transpose()?,
                    check: egress_check_url
                        .as_deref()
                        .map(|url| {
                            let check =
                                rays_network::health::ExitCheck::new(url, egress_expect_ip)?;
                            match egress_check_fallback_url.as_deref() {
                                Some(alternate) => check.with_fallback(alternate),
                                None => Ok(check),
                            }
                        })
                        .transpose()?,
                    doh: egress_doh,
                    udp: egress_udp,
                };
                config.validate()?;
                Some(config)
            };
            ensure!(
                (tls_listen.is_some() || quic_listen.is_some() || http3_listen.is_some())
                    == native_cert_der.is_some(),
                "native certificate requires a TLS, QUIC, or HTTP/3 listener"
            );
            let native_listeners =
                if let (Some(certificate), Some(key)) = (native_cert_der, native_key_der) {
                    let certificate_der = read_bounded_bytes(&certificate, 16 * 1024)?;
                    check_private_destination(&key)?;
                    Some(rays_runtime::NativeListeners {
                        tls_listen,
                        quic_listen,
                        certificate_der,
                        private_key_pkcs8_der: read_bounded_bytes(&key, 16 * 1024)?,
                    })
                } else {
                    None
                };
            let password = std::env::var("RAYS_ADMIN_PASSWORD")
                .context("set RAYS_ADMIN_PASSWORD (minimum 12 bytes)")?;
            let ingress = cloudflare_config
                .as_ref()
                .map(|path| managed_ingress::Config::load(path, listen, public_base.as_deref()))
                .transpose()?;
            let public_base = ingress
                .as_ref()
                .map(|config| config.public_base())
                .or(public_base);
            let instances = ingress
                .as_ref()
                .map(|config| config.instances(&state_dir))
                .unwrap_or_default();
            let preparation = async {
                let mut origins = Vec::new();
                for (config, directory) in &instances {
                    let workers = config.provision(directory).await?;
                    origins.push(config.public_base());
                    origins.extend(workers);
                }
                Ok::<Vec<String>, anyhow::Error>(origins)
            };
            let managed_origins = tokio::select! {
                result = preparation => result?,
                _ = shutdown_signal() => return Ok(()),
            };
            let worker_base_origins: Vec<String> = extra_public_origins
                .iter()
                .cloned()
                .chain(instances.iter().map(|(config, _)| config.public_base()))
                .chain(public_base.clone())
                .collect();
            extra_public_origins.extend(managed_origins);
            let mut worker_pool = if ingress.is_some() {
                let mut origins = extra_public_origins.clone();
                if let Some(base) = &public_base {
                    origins.insert(0, base.clone());
                }
                Some(managed_ingress::worker_pool::WorkerPool::new(
                    origins,
                    state_dir.join("worker-health.json"),
                )?)
            } else {
                None
            };
            if let Some(pool) = &worker_pool {
                extra_public_origins = pool.available_origins();
            }
            let handle = rays_runtime::start_with_gateways(
                rays_runtime::ServerOptions {
                    limits: rays_runtime::ServerLimits {
                        max_carriers: max_carriers as usize,
                        max_flows: max_flows as usize,
                    },
                    listen,
                    state_dir: state_dir.clone(),
                    web_dir,
                    public_base,
                    admin_password: password,
                    totp_seed: std::env::var("RAYS_ADMIN_TOTP_SEED").ok(),
                    allow_private_targets,
                    egress_socks: None,
                    direct: rays_runtime::DirectListeners {
                        enabled: enable_direct,
                        tls13_only,
                        tcp: tcp_listen,
                        smtp: smtp_listen,
                        http: http_listen,
                        http3: http3_listen,
                        public_ip: direct_public_ip,
                    },
                    native_listeners,
                    extra_public_origins,
                },
                gateways,
            )
            .await?;
            eprintln!("Rays Connect origin listening on {}", handle.address);
            let stopping = handle.shutdown_token();
            let policy = handle.policy_controller();
            let wait = handle.wait();
            tokio::pin!(wait);
            let mut connectors: Vec<Option<rays_runtime::connector::CloudflaredConnector>> =
                Vec::new();
            for (config, directory) in &instances {
                let started = tokio::select! {
                    result = config.start_connector(directory) => result,
                    _ = shutdown_signal() => {
                        for child in connectors.iter_mut().flatten() {
                            let _ = child.stop().await;
                        }
                        stopping.cancel(); wait.await?; return Ok(());
                    }
                };
                match started {
                    Ok(child) => connectors.push(Some(child)),
                    Err(_) => {
                        eprintln!(
                            "Ingress {} unavailable; connector will retry",
                            config.public_base()
                        );
                        connectors.push(None);
                    }
                }
            }
            let worker_stopping = stopping.clone();
            let worker_checks = if let (Some(config), Some(path), Some(pool)) = (
                ingress.clone(),
                cloudflare_config.clone(),
                worker_pool.take(),
            ) {
                let (sender, mut commands) = tokio::sync::mpsc::channel(16);
                policy.set_worker_accounts(sender);
                let mut admin = managed_ingress::worker_admin::WorkerAdmin::new(
                    config,
                    path,
                    state_dir.clone(),
                    pool,
                    worker_base_origins,
                    policy,
                );
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            _ = worker_stopping.cancelled() => break,
                            Some(command) = commands.recv() => {
                                tokio::select! { _ = worker_stopping.cancelled() => break, _ = admin.command(command) => {} }
                            },
                            _ = interval.tick() => {
                                // Connector startup has completed before health probes begin.
                                tokio::select! {
                                    _ = worker_stopping.cancelled() => break,
                                    result = admin.refresh() => if result.is_err() { eprintln!("Worker health publication failed; keeping last policy"); }
                                }
                                tokio::select! { _ = worker_stopping.cancelled() => break, _ = admin.refresh_usage() => {} }
                            }
                        }
                    }
                })
            } else {
                tokio::spawn(async {})
            };
            let mut checks = tokio::time::interval(std::time::Duration::from_secs(15));
            let result = loop {
                tokio::select! {
                    result = &mut wait => break result,
                    _ = shutdown_signal() => { stopping.cancel(); break wait.await; },
                    _ = checks.tick(), if !instances.is_empty() => {
                        for (index, (config, directory)) in instances.iter().enumerate() {
                            let failed = if let Some(child) = connectors[index].as_mut() {
                                child.wait_ready(std::time::Duration::from_secs(2)).await.is_err()
                            } else { true };
                            if failed {
                                if let Some(mut child) = connectors[index].take() { let _ = child.stop().await; }
                                // Leave healthy connectors and the origin running while
                                // recovering only the failed access path.
                                connectors[index] = tokio::select! {
                                    result = config.start_connector(directory) => result.ok(),
                                    _ = shutdown_signal() => { stopping.cancel(); None },
                                };
                            }
                        }
                    }
                }
            };
            stopping.cancel();
            let _ = worker_checks.await;
            for child in connectors.iter_mut().flatten() {
                let _ = child.stop().await;
            }
            result?;
        }
    }
    Ok(())
}
fn print_probe_table(report: &rays_network::client::ProbeReport) {
    let ms = |value: Option<u64>| value.map_or_else(|| "-".into(), |v| v.to_string());
    println!(
        "Times in ms. Setup includes authentication. Exit includes the requested HTTPS check."
    );
    println!(
        "{:<14} {:<13} {:>5} {:>6} {:>4} {:>5} {:>6} {:>7}  Result",
        "Endpoint", "Transport", "Setup", "Median", "P95", "Exit", "Mbps", "Replies"
    );
    for row in &report.measurements {
        let result = row.failure.unwrap_or_else(|| {
            if report.selected.as_ref() == Some(&row.id) {
                "Selected"
            } else {
                "OK"
            }
        });
        println!(
            "{:<14} {:<13} {:>5} {:>6} {:>4} {:>5} {:>6} {:>7}  {}",
            row.id,
            format!("{:?}", row.transport),
            ms(row.cold_ms),
            ms(row.median_ms),
            ms(row.p95_ms),
            ms(row.exit_ms),
            row.download_mbps
                .map_or_else(|| "-".into(), |v| format!("{v:.2}")),
            format!("{}/{}", row.successful, row.samples),
            result
        );
    }
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = rays_network::storage::create_private(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Reserves the final name with mode 0600 before contacting the control plane. The final profile
/// is written through the reservation's already-open handle, so an existing destination can
/// never consume a one-time token and publication never follows a destination symlink.
struct PrivateReservation {
    path: PathBuf,
    file: Option<std::fs::File>,
    committed: bool,
}

impl PrivateReservation {
    #[cfg(any(unix, windows))]
    fn create(path: &Path) -> Result<Self> {
        check_private_destination(path)?;
        let file = rays_network::storage::create_private(path)
            .with_context(|| format!("could not reserve private output {}", path.display()))?;
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
            committed: false,
        })
    }

    #[cfg(not(any(unix, windows)))]
    fn create(_path: &Path) -> Result<Self> {
        anyhow::bail!("private enrollment output is unsupported on this platform")
    }

    fn publish(mut self, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        let file = self
            .file
            .as_mut()
            .context("private output reservation unavailable")?;
        file.write_all(bytes)?;
        file.sync_all()?;
        ensure!(
            self.is_still_our_path(),
            "private output changed during enrollment"
        );
        // Once the file's contents are durable, keep the valid credentials even if syncing the
        // directory entry fails. Returning an error must not destroy a successfully enrolled key.
        self.committed = true;
        #[cfg(unix)]
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        #[cfg(unix)]
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .context(
                "profile is complete, but output directory durability could not be confirmed",
            )?;
        ensure!(
            self.is_still_our_path(),
            "private output changed during enrollment"
        );
        Ok(())
    }

    fn is_still_our_path(&self) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        let Ok(path_file) = std::fs::symlink_metadata(&self.path) else {
            return false;
        };
        if !path_file.is_file() || path_file.file_type().is_symlink() {
            return false;
        }
        #[cfg(windows)]
        {
            rays_network::storage::same_private_file(file, &self.path)
        }
        #[cfg(not(windows))]
        {
            file.metadata()
                .is_ok_and(|open_file| same_file(&open_file, &path_file))
        }
    }
}

impl Drop for PrivateReservation {
    fn drop(&mut self) {
        if !self.committed && self.is_still_our_path() {
            #[cfg(windows)]
            if let Some(file) = &self.file {
                let _ = rays_network::storage::discard_private(file);
            }
            #[cfg(not(windows))]
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(any(unix, windows)))]
fn same_file(_left: &std::fs::Metadata, _right: &std::fs::Metadata) -> bool {
    false
}

async fn enroll_to_path(
    mut config: rays_network::enrollment::EnrollmentConfig,
    output: &Path,
) -> Result<()> {
    let mut token = Zeroizing::new(std::mem::take(&mut config.one_time_token));
    let reservation = PrivateReservation::create(output)?;
    config.one_time_token = std::mem::take(&mut *token);
    let profile = rays_network::enrollment::enroll(config).await?;
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&profile)?);
    reservation.publish(&bytes)
}

async fn shutdown_signal() {
    #[cfg(windows)]
    if let Ok(mut signal) = tokio::signal::windows::ctrl_break() {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = signal.recv() => {},
        }
        return;
    }
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = term.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn cloudflare_api(
    account_id: String,
    zone_id: String,
) -> Result<rays_control::cloudflare::CloudflareProvisioner> {
    let token = std::env::var("RAYS_CLOUDFLARE_API_TOKEN")
        .context("set RAYS_CLOUDFLARE_API_TOKEN using your secret manager")?;
    Ok(rays_control::cloudflare::CloudflareProvisioner::new(
        rays_control::cloudflare::CloudflareApiToken::new(token)?,
        account_id,
        zone_id,
    )?)
}
fn read_private_file(path: &Path, limit: u64) -> Result<String> {
    use std::io::Read;
    check_private_destination(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file(),
        "private configuration must be a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.mode() & 0o077 == 0,
            "private file must be mode 0600"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "private configuration cannot be a reparse point"
        );
    }
    ensure!(metadata.len() <= limit, "private configuration too large");
    let mut contents = String::new();
    file.take(limit.saturating_add(1))
        .read_to_string(&mut contents)?;
    ensure!(
        contents.len() as u64 <= limit,
        "private configuration too large"
    );
    Ok(contents)
}
fn read_bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "configuration file too large");
    Ok(bytes)
}
fn check_private_destination(path: &Path) -> Result<()> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "private destination must be a regular file"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o077 == 0,
                "private file must be mode 0600"
            );
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure!(
        parent.is_dir(),
        "private destination directory does not exist"
    );
    Ok(())
}
fn replace_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use rand::RngCore;
    check_private_destination(path)?;
    let mut random = [0; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = parent.join(format!(".rays-write-{}.tmp", hex::encode(random)));
    let result = (|| -> Result<()> {
        write_secret(&temporary, bytes)?;
        rays_network::storage::replace_file(&temporary, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_actions_are_explicit_and_mutually_exclusive() {
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(
                ["rays-connect", "probe", "--profile", "one.rays"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
        };
        assert!(parse(&["--all", "--apply", "--table"]).is_ok());
        assert!(parse(&["--auto"]).is_ok());
        assert!(parse(&["--select", "h2-connect"]).is_ok());
        assert!(parse(&["--auto", "--apply"]).is_err());
        assert!(parse(&["--select", "tls-3", "--apply"]).is_err());
        assert!(parse(&["--select", "tls-3", "--auto"]).is_err());
        assert!(parse(&["--expect-exit-ip", "192.0.2.1"]).is_err());
        assert!(parse(&["--samples", "9"]).is_err());
        assert!(parse(&["--download-url", "https://example.test/"]).is_err());
        assert!(parse(&["--download-bytes", "65536"]).is_err());
        assert!(parse(&[
            "--download-url",
            "https://example.test/",
            "--download-bytes",
            "1048576"
        ])
        .is_ok());
        assert!(parse(&[
            "--download-url",
            "https://example.test/",
            "--download-bytes",
            "4194305"
        ])
        .is_err());
    }

    #[test]
    fn admission_caps_reject_zero_and_unbounded_values() {
        for flag in ["--max-carriers", "--max-flows"] {
            for value in ["0", "1000001", "18446744073709551615"] {
                assert!(Cli::try_parse_from(["rays-connect", "server", flag, value]).is_err());
            }
        }
        let cli = Cli::try_parse_from([
            "rays-connect",
            "server",
            "--max-carriers",
            "128",
            "--max-flows",
            "256",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Server {
                max_carriers: 128,
                max_flows: 256,
                ..
            }
        ));
    }

    #[test]
    fn enrollment_accepts_urlsafe_policy_keys_starting_with_hyphen() {
        let cli = Cli::try_parse_from([
            "rays-connect",
            "enroll",
            "--base",
            "https://example.com",
            "--server-public-key",
            &"01".repeat(32),
            "--policy-public-key",
            "-QAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "--output",
            "profile.json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Enroll {
                policy_public_key: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn private_replacement_is_complete_and_leaves_no_temporary_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.json");
        replace_private_file(&path, b"first checkpoint").unwrap();
        replace_private_file(&path, b"second checkpoint").unwrap();
        assert_eq!(read_private_file(&path, 64).unwrap(), "second checkpoint");
        assert!(read_private_file(&path, 4).is_err());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_files_reject_symlinks_and_public_permissions_without_modifying_target() {
        use std::os::unix::{fs::symlink, fs::PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret");
        write_secret(&path, b"preserve this secret").unwrap();
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(replace_private_file(&link, b"replacement").is_err());
        assert!(read_private_file(&link, 64).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(replace_private_file(&path, b"replacement").is_err());
        assert!(read_private_file(&path, 64).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"preserve this secret");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn enrollment_existing_output_is_rejected_before_any_control_request() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("profile.json");
        std::fs::write(&output, b"existing profile").unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let config = rays_network::enrollment::EnrollmentConfig {
            control_base: format!("http://{address}"),
            one_time_token: "A".repeat(43),
            server_public_key: "11".repeat(32),
            policy_public_key: None,
            name: "test device".into(),
        };
        let result = enroll_to_path(config, &output).await;
        assert!(result.is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"existing profile");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn enrollment_reservation_publishes_private_file_and_removes_owned_partial() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("profile.json");
        PrivateReservation::create(&output)
            .unwrap()
            .publish(b"validated profile")
            .unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"validated profile");
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let partial = directory.path().join("partial.json");
        let reservation = PrivateReservation::create(&partial).unwrap();
        assert!(partial.exists());
        drop(reservation);
        assert!(!partial.exists());
    }
}
