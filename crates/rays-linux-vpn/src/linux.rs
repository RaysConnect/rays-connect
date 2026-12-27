use anyhow::{bail, ensure, Context, Result};
use std::{
    fs::OpenOptions,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    process::Command,
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio_util::sync::CancellationToken;

const TABLE: &str = "42420";
const IFACE: &str = "rays0";
const PRIORITIES: [&str; 3] = ["12420", "12421", "12422"];
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    owner_pid: i32,
    owner_uid: u32,
    interface: String,
}

fn output(program: &str, args: &[&str]) -> Result<String> {
    let result = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .output()?;
    ensure!(
        result.status.success(),
        "{program}: {}",
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8(result.stdout)?.trim().into())
}
fn ip(args: &[&str]) -> Result<String> {
    output("/usr/sbin/ip", args)
}
fn owner(config: &Config) -> Result<OwnedFd> {
    ensure!(
        config.owner_pid > 1 && config.owner_uid > 0,
        "Invalid VPN owner"
    );
    let path = format!("/proc/{}", config.owner_pid);
    ensure!(
        std::fs::metadata(&path)?.uid() == config.owner_uid,
        "VPN owner UID mismatch"
    );
    let identity = std::fs::read_to_string(format!("{path}/stat"))?;
    let birth = identity
        .rsplit_once(')')
        .context("Invalid owner process identity")?
        .1
        .split_whitespace()
        .nth(19)
        .context("Missing owner birth time")?
        .to_owned();
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, config.owner_pid, 0) };
    ensure!(fd >= 0, "Cannot watch VPN owner process");
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    ensure!(
        std::fs::metadata(&path)?.uid() == config.owner_uid,
        "VPN owner changed"
    );
    let current = std::fs::read_to_string(format!("{path}/stat"))?;
    ensure!(
        current
            .rsplit_once(')')
            .and_then(|(_, v)| v.split_whitespace().nth(19))
            == Some(birth.as_str()),
        "VPN owner was replaced"
    );
    Ok(fd)
}
fn exited(fd: &OwnedFd) -> bool {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut poll, 1, 0) != 0 }
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Routes {
    added: Vec<(String, Vec<String>)>,
    dns: bool,
}
impl Routes {
    fn new() -> Self {
        Self {
            added: vec![],
            dns: false,
        }
    }
    fn persist(&self) -> Result<()> {
        use std::io::Write;
        let path = "/run/rays-linux-vpn.json";
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            ensure!(
                metadata.uid() == 0 && metadata.is_file() && !metadata.file_type().is_symlink(),
                "Invalid route journal"
            );
        }
        let temporary = format!("{path}.{}", std::process::id());
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)?;
        let result = (|| -> Result<()> {
            file.write_all(&serde_json::to_vec(self)?)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }
    fn recover() -> Result<()> {
        use std::io::Read;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open("/run/rays-linux-vpn.json")
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            file.metadata()?.uid() == 0 && file.metadata()?.len() < 8192,
            "Invalid route journal"
        );
        let mut bytes = vec![];
        file.take(8192).read_to_end(&mut bytes)?;
        let mut old: Self = serde_json::from_slice(&bytes)?;
        ensure!(old.added.len() <= 6, "Invalid route journal entries");
        old.cleanup()
    }
    fn rule(&mut self, family: &str, args: &[&str]) -> Result<()> {
        let mut command = vec![family, "rule", "add"];
        command.extend_from_slice(args);
        self.added
            .push((family.into(), args.iter().map(|v| (*v).into()).collect()));
        self.persist()?;
        ip(&command)?;
        Ok(())
    }
    fn cleanup(&mut self) -> Result<()> {
        let mut errors = vec![];
        if self.dns && ip(&["link", "show", IFACE]).is_ok() {
            if let Err(e) = output("/usr/bin/resolvectl", &["revert", IFACE]) {
                errors.push(e.to_string());
            } else {
                self.dns = false;
            }
        }
        let mut remaining = vec![];
        while let Some((family, args)) = self.added.pop() {
            let mut command = vec![family.as_str(), "rule", "del"];
            command.extend(args.iter().map(String::as_str));
            if let Err(e) = ip(&command) {
                let still_present = ip(&[&family, "rule", "show"])
                    .map(|rules| {
                        rules
                            .lines()
                            .any(|line| line.starts_with(&format!("{}:", args[1])))
                    })
                    .unwrap_or(true);
                if still_present {
                    errors.push(e.to_string());
                    remaining.push((family, args));
                }
            }
        }
        self.added = remaining;
        if errors.is_empty() {
            let _ = std::fs::remove_file("/run/rays-linux-vpn.json");
            Ok(())
        } else {
            bail!(errors.join("; "))
        }
    }
}
impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

pub async fn run() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "Administrator authorization is required"
    );
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/rays-linux-vpn.lock")?;
    ensure!(lock.metadata()?.uid() == 0, "Invalid VPN lock owner");
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "Another Linux VPN session is active"
    );
    let mut input = BufReader::new(tokio::io::stdin().take(4097)).lines();
    let line = tokio::time::timeout(Duration::from_secs(10), input.next_line())
        .await??
        .context("Missing VPN configuration")?;
    ensure!(line.len() < 4096, "VPN configuration too large");
    let config: Config = serde_json::from_str(&line)?;
    let pk_uid = std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    ensure!(
        pk_uid.is_none() || pk_uid == Some(config.owner_uid),
        "Authorization owner mismatch"
    );
    ensure!(
        !config.interface.is_empty()
            && config.interface.len() < 16
            && config
                .interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "Invalid physical interface"
    );
    let owner = owner(&config)?;
    let defaults: serde_json::Value =
        serde_json::from_str(&ip(&["-j", "route", "show", "default"])?)?;
    ensure!(
        defaults.as_array().is_some_and(|rows| rows
            .iter()
            .any(|r| r["dev"].as_str() == Some(&config.interface))),
        "Physical default route changed; retry VPN"
    );
    ensure!(
        ip(&["link", "show", IFACE]).is_err(),
        "A Rays interface already exists"
    );
    Routes::recover()?;
    for family in ["-4", "-6"] {
        let rules: serde_json::Value = serde_json::from_str(&ip(&[family, "-j", "rule", "show"])?)?;
        ensure!(
            !rules.as_array().unwrap().iter().any(|r| PRIORITIES
                .iter()
                .any(|p| r["priority"].as_u64() == p.parse().ok())),
            "VPN rule priorities are already in use"
        );
        let routes = ip(&[family, "route", "show", "table", TABLE]).unwrap_or_default();
        ensure!(routes.is_empty(), "VPN route table is already in use");
    }
    // Link-scoped resolved configuration disappears with the nonpersistent TUN, even after SIGKILL.
    output("/usr/bin/resolvectl", &["status"])?;
    let mut tun_config = tun::Configuration::default();
    tun_config
        .tun_name(IFACE)
        .address((198, 18, 0, 1))
        .netmask((255, 255, 255, 255))
        .mtu(1400)
        .up();
    let device = tun::create_as_async(&tun_config)?;
    // A local-only IPv6 address captures IPv6 without advertising public IPv6 connectivity.
    ip(&["-6", "addr", "add", "fd72:6179:7300::1/128", "dev", IFACE])?;
    ip(&[
        "-4", "route", "add", "table", TABLE, "default", "dev", IFACE,
    ])?;
    ip(&[
        "-6", "route", "add", "table", TABLE, "default", "dev", IFACE,
    ])?;
    let mut routes = Routes::new();
    for family in ["-4", "-6"] {
        // Explicit physical sockets keep their original gateway. LAN routes retain SSH access.
        routes.rule(
            family,
            &[
                "priority",
                PRIORITIES[0],
                "oif",
                &config.interface,
                "lookup",
                "main",
            ],
        )?;
        routes.rule(
            family,
            &[
                "priority",
                PRIORITIES[1],
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ],
        )?;
        routes.rule(family, &["priority", PRIORITIES[2], "lookup", TABLE])?;
    }
    routes.dns = true;
    routes.persist()?;
    output("/usr/bin/resolvectl", &["dns", IFACE, "198.18.0.2"])?;
    output("/usr/bin/resolvectl", &["domain", IFACE, "~."])?;
    output("/usr/bin/resolvectl", &["default-route", IFACE, "yes"])?;
    let cancel = CancellationToken::new();
    let args = tun2proxy::Args {
        proxy: tun2proxy::ArgProxy::try_from("socks5://127.0.0.1:1080")?,
        setup: false,
        dns: tun2proxy::ArgDns::Virtual,
        ipv6_enabled: true,
        mtu: 1400,
        virtual_dns_pool: "198.19.0.0/16".parse().expect("fixed DNS pool"),
        max_sessions: 4096,
        exit_on_fatal_error: false,
        ..Default::default()
    };
    let worker_cancel = cancel.clone();
    let mut worker =
        tokio::spawn(async move { tun2proxy::run(device, 1400, args, worker_cancel).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    ensure!(!worker.is_finished(), "Packet bridge failed to start");
    println!(
        "{}",
        serde_json::json!({"state":"running","interface":IFACE,"cleanupPending":false})
    );
    let mut poll = tokio::time::interval(Duration::from_millis(100));
    let mut failed = false;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = poll.tick() => if exited(&owner) { break; },
            _ = input.next_line() => break,
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
            _ = &mut worker => { failed = true; break; }
        }
    }
    // Restore policy/DNS before closing the packet worker. Never leave a dead default route.
    let cleanup = routes.cleanup();
    cancel.cancel();
    if !failed {
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut worker).await;
        worker.abort();
    }
    cleanup?;
    ensure!(!failed, "Packet bridge exited unexpectedly");
    println!(
        "{}",
        serde_json::json!({"state":"stopped","cleanupPending":false})
    );
    drop(lock);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owner_watch_latches_a_killed_process() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let config = Config {
            owner_pid: child.id() as i32,
            owner_uid: unsafe { libc::getuid() },
            interface: "lo".into(),
        };
        let watch = owner(&config).unwrap();
        assert!(!exited(&watch));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(exited(&watch));
        assert!(exited(&watch));
    }
    #[test]
    fn owner_watch_rejects_wrong_identity() {
        let config = Config {
            owner_pid: std::process::id() as i32,
            owner_uid: unsafe { libc::getuid() } + 1,
            interface: "lo".into(),
        };
        assert!(owner(&config).is_err());
    }
    #[test]
    fn config_rejects_unknown_fields() {
        assert!(serde_json::from_str::<Config>(
            r#"{"owner_pid":3,"owner_uid":1000,"interface":"eth0","command":"anything"}"#
        )
        .is_err());
    }
}
