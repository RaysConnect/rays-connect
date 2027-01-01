use rays_windows_vpn::{SessionConfig, VpnStatus};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::watch,
};
use tokio_util::sync::CancellationToken;

const HELPER: &[u8] = include_bytes!(env!("RAYS_WINDOWS_VPN_HELPER"));
struct Process(usize);
unsafe impl Send for Process {}
impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0 as _);
        }
    }
}

pub struct Session {
    status: watch::Receiver<VpnStatus>,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}
#[derive(Default)]
pub struct Controller {
    session: Option<Session>,
}
pub fn stopped() -> VpnStatus {
    VpnStatus {
        state: "stopped".into(),
        ..Default::default()
    }
}

pub fn protect_path(path: &Path, directory: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let path = path.to_string_lossy().replace('\'', "''");
    let kind = if directory { "Directory" } else { "File" };
    let flags = if directory { "OICI" } else { "" };
    let script=format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $p='{path}'; $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $access=[System.Security.AccessControl.AccessControlSections]::Access; $acl=[System.IO.{kind}]::GetAccessControl($p,$access); $acl.SetSecurityDescriptorSddlForm(\"D:P(A;{flags};FA;;;$sid)(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)\",$access); [System.IO.{kind}]::SetAccessControl($p,$acl)");
    // The only variable shell input is a single-quoted literal filesystem path.
    let encoded = base64_encode_utf16(&script);
    let output = std::process::Command::new(
        PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing SystemRoot")?)
            .join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    )
    .env_remove("PSModulePath")
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-OutputFormat",
        "Text",
        "-EncodedCommand",
        &encoded,
    ])
    .creation_flags(0x08000000)
    .output()
    .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "Could not protect Windows app data: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}
fn base64_encode_utf16(script: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
}

/// Capture direct egress before the VPN changes routes or name resolution.
pub async fn physical_context() -> Result<rays_network::mac_egress::Context, String> {
    tokio::task::spawn_blocking(|| {
        use std::os::windows::process::CommandExt;
        let script = r#"$ErrorActionPreference='Stop';
$route=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore | Where-Object {$_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -notlike 'Rays VPN *'} | Sort-Object @{Expression={$_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric}} | Select-Object -First 1;
if (!$route) {throw 'No physical IPv4 default gateway'};
$dns=@((Get-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4).ServerAddresses);
@{interface=[string]$route.InterfaceIndex;dnsServers=$dns} | ConvertTo-Json -Compress"#;
        let output = std::process::Command::new(PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing SystemRoot")?)
            .join("System32/WindowsPowerShell/v1.0/powershell.exe"))
            .env_remove("PSModulePath")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &base64_encode_utf16(script)])
            .creation_flags(0x08000000).output().map_err(|e| e.to_string())?;
        if !output.status.success() { return Err("Could not capture the physical interface and DNS before VPN setup".into()); }
        serde_json::from_slice(&output.stdout).map_err(|_| "Invalid physical network snapshot".into())
    }).await.map_err(|e| e.to_string())?
}

fn cleanup_confirmed(config: &SessionConfig) -> bool {
    use std::os::windows::process::CommandExt;
    let script = format!("$ErrorActionPreference='Stop'; if (Get-NetAdapter -Name '{}' -ErrorAction SilentlyContinue) {{exit 1}}; if (Get-DnsClientNrptRule | Where-Object {{$_.DisplayName -eq '{}' -or $_.DisplayName -eq '{} ingress'}}) {{exit 1}}; if (Get-NetRoute -PolicyStore ActiveStore | Where-Object {{$_.RouteMetric -eq {}}}) {{exit 1}}; exit 0", config.adapter(),config.rule(),config.rule(),config.metric());
    let Some(root) = std::env::var_os("SystemRoot") else {
        return false;
    };
    std::process::Command::new(
        PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    )
    .env_remove("PSModulePath")
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-OutputFormat",
        "Text",
        "-EncodedCommand",
        &base64_encode_utf16(&script),
    ])
    .creation_flags(0x08000000)
    .output()
    .is_ok_and(|o| o.status.success())
}

async fn proxy_ipv6_available() -> bool {
    let probe = async {
        let addresses = tokio::net::lookup_host(("example.com", 443)).await.ok()?;
        let target = addresses
            .filter_map(|a| match a.ip() {
                std::net::IpAddr::V6(ip) => Some(ip),
                _ => None,
            })
            .next()?;
        let mut socket = tokio::net::TcpStream::connect("127.0.0.1:1080")
            .await
            .ok()?;
        socket.write_all(&[5, 1, 0]).await.ok()?;
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await.ok()?;
        if greeting != [5, 0] {
            return None;
        }
        let mut request = vec![5, 1, 0, 4];
        request.extend_from_slice(&target.octets());
        request.extend_from_slice(&443u16.to_be_bytes());
        socket.write_all(&request).await.ok()?;
        let mut reply = [0; 4];
        socket.read_exact(&mut reply).await.ok()?;
        (reply[0] == 5 && reply[1] == 0).then_some(())
    };
    tokio::time::timeout(Duration::from_secs(8), probe)
        .await
        .is_ok_and(|r| r.is_some())
}

fn elevate(helper: &Path, config: &Path) -> Result<Process, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::{
        Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::SW_HIDE,
    };
    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }
    let file = wide(helper.as_os_str());
    // Windows cannot elevate an EFS-encrypted executable. The helper contains
    // no credentials; its private ACL and embedded hash still protect it.
    use std::os::windows::fs::MetadataExt;
    if std::fs::metadata(helper)
        .map_err(|e| e.to_string())?
        .file_attributes()
        & 0x4000
        != 0
    {
        #[link(name = "Advapi32")]
        unsafe extern "system" {
            fn DecryptFileW(path: *const u16, reserved: u32) -> i32;
        }
        if unsafe { DecryptFileW(file.as_ptr(), 0) } == 0 {
            return Err(format!(
                "Could not prepare the VPN helper for administrator setup: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    let verb = wide(std::ffi::OsStr::new("runas"));
    let args = wide(std::ffi::OsStr::new(&format!(
        "--session \"{}\"",
        config.display()
    )));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = args.as_ptr();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        return Err(format!(
            "Windows administrator setup was cancelled or failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if info.hProcess.is_null() {
        return Err("Windows did not provide a VPN helper process".into());
    }
    Ok(Process(info.hProcess as usize))
}

impl Controller {
    pub fn status(&self) -> VpnStatus {
        self.session
            .as_ref()
            .map(|s| s.status.borrow().clone())
            .unwrap_or_else(stopped)
    }
    pub async fn stop(&mut self) -> Result<VpnStatus, String> {
        let Some(session) = self.session.as_mut() else {
            return Ok(stopped());
        };
        session.stop.cancel();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
        loop {
            let status = session.status.borrow().clone();
            if !status.cleanup_pending && matches!(status.state.as_str(), "stopped" | "failed") {
                // The helper has confirmed ownership-scoped route and DNS cleanup.
                self.session.take();
                return Ok(status);
            }
            if tokio::time::timeout_at(deadline, session.status.changed())
                .await
                .is_err()
            {
                return Err(
                    "Windows VPN cleanup has not completed; the local proxy was kept running"
                        .into(),
                );
            }
            if session.status.has_changed().is_err() && session.status.borrow().cleanup_pending {
                return Err("Windows VPN helper disconnected before cleanup was confirmed".into());
            }
        }
    }
    pub async fn start(
        &mut self,
        directory: PathBuf,
        ingress: Vec<std::net::IpAddr>,
        ingress_names: Vec<String>,
        physical_interface: u32,
    ) -> Result<VpnStatus, String> {
        if let Some(session) = &self.session {
            let status = session.status.borrow().clone();
            if status.cleanup_pending {
                return Ok(status);
            }
            if !session.task.is_finished() {
                return Err("Windows VPN is still stopping".into());
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let session = uuid::Uuid::new_v4();
        let config = SessionConfig {
            control: listener.local_addr().map_err(|e| e.to_string())?,
            token: format!(
                "{}{}",
                uuid::Uuid::new_v4().simple(),
                uuid::Uuid::new_v4().simple()
            ),
            session,
            ingress,
            ingress_names,
            dns: "1.1.1.1".parse().unwrap(),
            ipv6_egress: proxy_ipv6_available().await,
            physical_interface: Some(physical_interface),
        };
        config.validate().map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
        super::set_private_permissions(&directory, true)?;
        let helper = directory.join(format!(
            "rays-windows-vpn-{}.exe",
            env!("RAYS_WINDOWS_VPN_HELPER_SHA256")
        ));
        if !helper.exists() {
            super::write_private_file(&helper, HELPER)?;
        }
        let metadata = std::fs::symlink_metadata(&helper).map_err(|e| e.to_string())?;
        if metadata.file_type().is_symlink()
            || format!(
                "{:x}",
                Sha256::digest(std::fs::read(&helper).map_err(|e| e.to_string())?)
            ) != env!("RAYS_WINDOWS_VPN_HELPER_SHA256")
        {
            return Err("Bundled Windows VPN helper verification failed".into());
        }
        let path = directory.join(format!("session-{session}.json"));
        super::write_private_file(
            &path,
            &serde_json::to_vec(&config).map_err(|e| e.to_string())?,
        )?;
        let helper_path = helper.clone();
        let config_path = path.clone();
        let process = tokio::task::spawn_blocking(move || elevate(&helper_path, &config_path))
            .await
            .map_err(|e| e.to_string())??;
        let (sender, status) = watch::channel(VpnStatus {
            state: "starting".into(),
            socks_ready: true,
            ..Default::default()
        });
        let stop = CancellationToken::new();
        let stopping = stop.clone();
        let task = tokio::spawn(async move {
            let mut cleanup_pending = false;
            let result:Result<(),String>=async{
                let (stream,_)=tokio::time::timeout(Duration::from_secs(30),listener.accept()).await.map_err(|_|"VPN helper did not connect".to_string())?.map_err(|e|e.to_string())?;
                let (reader,mut writer)=stream.into_split();let mut lines=BufReader::new(reader).lines();
                let hello=tokio::time::timeout(Duration::from_secs(5),lines.next_line()).await.map_err(|_|"VPN helper handshake timeout".to_string())?.map_err(|e|e.to_string())?;
                if hello.as_deref()!=Some(&config.token){return Err("Untrusted VPN helper connection".into())}
                cleanup_pending=true;
                let mut ping = tokio::time::interval(Duration::from_secs(3));
                // A single fresh heartbeat suffices after sleep.
                ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut stop_sent = false;
                loop{tokio::select!{
                    _=stopping.cancelled(),if !stop_sent=>{writer.write_all(b"stop\n").await.map_err(|e|e.to_string())?;stop_sent=true;},
                    _=ping.tick(),if !stop_sent=>{writer.write_all(b"ping\n").await.map_err(|e|e.to_string())?;},
                    line=lines.next_line()=>{
                        let line=line.map_err(|e|e.to_string())?.ok_or("Windows VPN helper closed its control channel")?;
                        if line.len()>16384{return Err("Oversized Windows VPN status".into())}
                        let status:VpnStatus=serde_json::from_str(&line).map_err(|_|"Invalid Windows VPN helper status".to_string())?;
                        cleanup_pending=status.cleanup_pending;let complete=!cleanup_pending && matches!(status.state.as_str(),"stopped"|"failed");
                        let _=sender.send(status);if complete{break}
                    }
                }}
                Ok(())
            }.await;
            if let Err(error) = result {
                // A crashed worker's independent watchdog restores networking.
                // Confirm its work before releasing the proxy or permitting retry.
                if cleanup_pending {
                    for _ in 0..10 {
                        let check = config.clone();
                        if tokio::task::spawn_blocking(move || cleanup_confirmed(&check))
                            .await
                            .unwrap_or(false)
                        {
                            cleanup_pending = false;
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                let _ = sender.send(VpnStatus {
                    state: if cleanup_pending {
                        "cleanup_pending"
                    } else {
                        "failed"
                    }
                    .into(),
                    cleanup_pending,
                    socks_ready: true,
                    error: Some(error),
                    ..Default::default()
                });
            }
            let _ = std::fs::remove_file(path);
            drop(process);
        });
        self.session = Some(Session { status, stop, task });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        let session = self.session.as_mut().unwrap();
        loop {
            let status = session.status.borrow().clone();
            if status.state != "starting" {
                return Ok(status);
            }
            if tokio::time::timeout_at(deadline, session.status.changed())
                .await
                .is_err()
            {
                session.stop.cancel();
                return Err("Windows VPN setup timed out; cleanup was requested".into());
            }
            if session.status.has_changed().is_err() && session.status.borrow().state == "starting"
            {
                return Err("Windows VPN helper exited during setup".into());
            }
        }
    }
}
