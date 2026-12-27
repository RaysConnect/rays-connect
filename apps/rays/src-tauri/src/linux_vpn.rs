//! A per-session polkit-authorized helper. No permanent setuid executable or stored sudo password.
use serde::{Deserialize, Serialize};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    sync::watch,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub cleanup_pending: bool,
}
impl Default for Status {
    fn default() -> Self {
        Self {
            state: "stopped".into(),
            error: None,
            cleanup_pending: false,
        }
    }
}
struct Session {
    status: watch::Receiver<Status>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
#[derive(Default)]
pub struct Controller {
    session: Option<Session>,
}
impl Controller {
    pub fn status(&self) -> Status {
        self.session
            .as_ref()
            .map(|s| s.status.borrow().clone())
            .unwrap_or_default()
    }
    pub async fn start(&mut self, directory: &Path, interface: &str) -> Result<Status, String> {
        self.stop().await?;
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
        super::validate_private_owner(directory)?;
        super::set_private_permissions(directory, true)?;
        super::validate_private_path(directory, true)?;
        let helper = directory.join("rays-linux-vpn");
        super::write_private_file(&helper, include_bytes!(env!("RAYS_LINUX_VPN_HELPER")))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let mut child = tokio::process::Command::new("/usr/bin/pkexec")
            .arg(&helper)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("Could not open Linux authorization: {e}"))?;
        let mut stdin = child.stdin.take().ok_or("Missing helper input")?;
        let mut lines = BufReader::new(child.stdout.take().ok_or("Missing helper status")?).lines();
        let config = serde_json::json!({"owner_pid":std::process::id(),"owner_uid":unsafe{libc::getuid()},"interface":interface});
        stdin
            .write_all(format!("{config}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let (tx, rx) = watch::channel(Status {
            state: "starting".into(),
            ..Default::default()
        });
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let task = tokio::spawn(async move {
            let mut stdin = Some(stdin);
            loop {
                tokio::select! {
                    _=stop_task.cancelled(), if stdin.is_some() => { stdin.take(); },
                    line=lines.next_line()=> match line {
                        Ok(Some(line)) if line.len()<4096 => {
                            if let Ok(status)=serde_json::from_str::<Status>(&line) { tx.send_replace(status); }
                        },
                        _=>break,
                    }
                }
            }
            let success = child.wait().await.is_ok_and(|s| s.success());
            if tx.borrow().state != "failed"
                && (!success || tx.borrow().state == "running" || tx.borrow().state == "starting")
            {
                tx.send_replace(Status {
                    state: "failed".into(),
                    error: Some("Linux VPN helper exited or authorization was cancelled".into()),
                    cleanup_pending: false,
                });
            }
        });
        self.session = Some(Session {
            status: rx,
            stop,
            task,
        });
        for _ in 0..600 {
            let status = self.status();
            if status.state != "starting" {
                return if status.state == "running" {
                    Ok(status)
                } else {
                    Err(status.error.unwrap_or("VPN setup failed".into()))
                };
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if let Some(session) = &self.session {
            session.stop.cancel();
        }
        Err("Linux administrator authorization timed out".into())
    }
    pub async fn stop(&mut self) -> Result<(), String> {
        if let Some(session) = self.session.as_mut() {
            session.stop.cancel();
            tokio::time::timeout(Duration::from_secs(10), &mut session.task)
                .await
                .map_err(|_| "Linux VPN cleanup has not completed; proxy kept running")?
                .map_err(|e| e.to_string())?;
            if session.status.borrow().cleanup_pending {
                return Err("Linux VPN cleanup is pending".into());
            }
        }
        self.session = None;
        Ok(())
    }
}

pub async fn physical_context() -> Result<rays_network::mac_egress::Context, String> {
    let result = tokio::process::Command::new("/usr/sbin/ip")
        .args(["-j", "route", "get", "1.1.1.1"])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err("No physical default route".into());
    }
    let routes: serde_json::Value =
        serde_json::from_slice(&result.stdout).map_err(|e| e.to_string())?;
    let interface = routes[0]["dev"]
        .as_str()
        .ok_or("Missing physical interface")?
        .to_string();
    if interface.starts_with("rays") {
        return Err("An earlier VPN route is still active".into());
    }
    let result = tokio::process::Command::new("/usr/bin/resolvectl")
        .args(["dns", &interface])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    let dns_servers = String::from_utf8_lossy(&result.stdout)
        .split_whitespace()
        .filter_map(|v| v.parse::<std::net::IpAddr>().ok())
        .filter(|ip| !ip.is_loopback())
        .collect();
    Ok(rays_network::mac_egress::Context {
        interface,
        dns_servers,
    })
}
