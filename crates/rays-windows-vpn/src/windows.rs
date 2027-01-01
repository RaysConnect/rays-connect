use anyhow::{ensure, Context, Result};
use base64::Engine;
use rays_windows_vpn::{validate_dns_policies, DnsPolicy, SessionConfig, VpnStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::IpAddr,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
};

const HIDDEN: u32 = 0x08000000;
const DRIVER: &[u8] = include_bytes!(env!("RAYS_WINTUN_DLL"));
const DRIVER_SHA: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const DNS_POLICY_SNAPSHOT: &str = r#"
$policies=@(foreach ($rule in @((Get-DnsClientNrptRule -ErrorAction Stop)) + @((Get-DnsClientNrptPolicy -Effective -ErrorAction Stop))) { if ($null -eq $rule) { continue }; foreach ($ns in $rule.Namespace) { @{namespace=[string]$ns;servers=@($rule.NameServers | Where-Object { $null -ne $_ -and [string]$_ -ne '' } | ForEach-Object { [string]$_ })} } })
"#;

#[derive(Clone, Serialize, Deserialize)]
struct Gateway {
    index: u32,
    next: IpAddr,
}
#[derive(Clone, Serialize, Deserialize)]
struct Plan {
    config: SessionConfig,
    v4: Gateway,
    v6: Option<Gateway>,
    physical_dns: Vec<IpAddr>,
    worker: u32,
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
fn powershell(script: &str) -> Result<String> {
    let script =
        format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; try {{ & {{ {script} }} }} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}");
    let encoded = base64::engine::general_purpose::STANDARD.encode(
        script
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let output = Command::new(powershell_path()?)
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encoded,
        ])
        .creation_flags(HIDDEN)
        .output()?;
    ensure!(
        output.status.success(),
        "Windows network setup: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim()
        .trim_start_matches('\u{feff}')
        .into())
}
fn powershell_path() -> Result<PathBuf> {
    Ok(
        PathBuf::from(std::env::var_os("SystemRoot").context("Missing SystemRoot")?)
            .join("System32/WindowsPowerShell/v1.0/powershell.exe"),
    )
}
fn snapshot(mut config: SessionConfig) -> Result<Plan> {
    let data = powershell(&format!("{DNS_POLICY_SNAPSHOT}\n{}",
        r#"
if (Get-NetAdapter -Name 'Rays VPN *' -ErrorAction SilentlyContinue) { throw 'Another Rays VPN adapter is already present. Stop it first.' }
if (Get-NetRoute -DestinationPrefix '10.203.254.0/24' -ErrorAction SilentlyContinue) { throw 'The VPN adapter subnet is already in use.' }
$v4=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object @{Expression={$_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric}} | Select-Object -First 1
if (!$v4) {throw 'No physical IPv4 default gateway'}
$v6=Get-NetRoute -DestinationPrefix '::/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '::' } | Sort-Object RouteMetric | Select-Object -First 1
$dns=@((Get-DnsClientServerAddress -InterfaceIndex $v4.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
if (!$dns.Count) {throw 'The physical interface has no IPv4 DNS resolver'}
@{physical_dns=$dns;policies=$policies;v4=@{index=$v4.InterfaceIndex;next=$v4.NextHop};v6=$(if($v6){@{index=$v6.InterfaceIndex;next=$v6.NextHop}}else{$null})} | ConvertTo-Json -Compress -Depth 5
"#,
    ))?;
    #[derive(Deserialize)]
    struct Snapshot {
        v4: Gateway,
        v6: Option<Gateway>,
        physical_dns: Vec<IpAddr>,
        policies: Vec<DnsPolicy>,
    }
    let s: Snapshot = serde_json::from_str(&data).context("Invalid gateway snapshot")?;
    let bypass: Vec<_> = config.ingress.iter().chain(s.physical_dns.iter()).copied().collect();
    validate_dns_policies(&s.policies, &config.ingress_names, &bypass)?;
    ensure!(config.physical_interface.is_none_or(|index| index == s.v4.index),
        "The physical network changed during VPN setup. Reconnect and try again.");
    if s.physical_dns.contains(&config.dns) {
        config.dns = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
            .iter()
            .map(|s| s.parse::<IpAddr>().unwrap())
            .find(|ip| !s.physical_dns.contains(ip))
            .context("No distinct tunnel DNS resolver")?;
    }
    Ok(Plan {
        config,
        v4: s.v4,
        v6: s.v6,
        physical_dns: s.physical_dns,
        worker: std::process::id(),
    })
}
fn bypass_script(plan: &Plan, remove: bool) -> String {
    let mut script = String::new();
    for ip in plan.config.ingress.iter().chain(plan.physical_dns.iter()) {
        let gateway = if ip.is_ipv4() {
            Some(&plan.v4)
        } else {
            plan.v6.as_ref()
        };
        let Some(gateway) = gateway else { continue };
        let prefix = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
        let query=format!("Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {} -PolicyStore ActiveStore -ErrorAction SilentlyContinue",gateway.index);
        if remove {
            script.push_str(&format!("{query} | Where-Object {{$_.NextHop -eq '{}' -and $_.RouteMetric -eq {}}} | Remove-NetRoute -Confirm:$false -ErrorAction Stop;",gateway.next,plan.config.metric()));
        } else {
            script.push_str(&format!("if (!({query})) {{ New-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {} -NextHop '{}' -RouteMetric {} -PolicyStore ActiveStore | Out-Null }};",gateway.index,gateway.next,plan.config.metric()));
        }
    }
    script
}
fn configure(plan: &Plan) -> Result<()> {
    powershell(&bypass_script(plan, false))?;
    let name = quote(&plan.config.adapter());
    powershell(&format!(
        r#"
$nic=Get-NetAdapter -Name {name} -ErrorAction Stop
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 1
New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress 'fd73:6179:7300::2' -PrefixLength 64 -AddressFamily IPv6 -PolicyStore ActiveStore | Out-Null
Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv6 -AutomaticMetric Disabled -InterfaceMetric 1
foreach ($prefix in @('0.0.0.0/1','128.0.0.0/1')) {{ New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $nic.ifIndex -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null }}
foreach ($prefix in @('::/1','8000::/1')) {{ New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $nic.ifIndex -NextHop '::' -RouteMetric 1 -PolicyStore ActiveStore | Out-Null }}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses '{}'
Add-DnsClientNrptRule -Namespace '.' -NameServers '{}' -DisplayName {} -Comment 'Rays temporary VPN session' | Out-Null
{}
Clear-DnsClientCache
"#,
        plan.config.dns,
        plan.config.dns,
        quote(&plan.config.rule()),
        if plan.config.ingress_names.is_empty() {
            String::new()
        } else {
            format!("Add-DnsClientNrptRule -Namespace @({}) -NameServers '127.0.0.2' -DisplayName {} -Comment 'Rays transport DNS recursion exception' | Out-Null",plan.config.ingress_names.iter().map(|s|quote(s)).collect::<Vec<_>>().join(","),quote(&format!("{} ingress",plan.config.rule())))
        }
    ))?;
    Ok(())
}
fn cleanup(plan: &Plan) -> Result<()> {
    let name = quote(&plan.config.adapter());
    let rule = quote(&plan.config.rule());
    // Remove only this session's policy, interface routes and uniquely tagged bypasses.
    powershell(&format!(
        r#"
Get-DnsClientNrptRule -ErrorAction Stop | Where-Object {{$_.DisplayName -eq {rule} -or $_.DisplayName -eq ({rule}+' ingress')}} | Remove-DnsClientNrptRule -Force -ErrorAction Stop
$nic=Get-NetAdapter -Name {name} -ErrorAction SilentlyContinue
if ($nic) {{ Get-NetRoute -InterfaceIndex $nic.ifIndex -PolicyStore ActiveStore | Where-Object {{$_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')}} | Remove-NetRoute -Confirm:$false -ErrorAction Stop }}
{}
Clear-DnsClientCache
if (Get-DnsClientNrptRule | Where-Object {{$_.DisplayName -eq {rule} -or $_.DisplayName -eq ({rule}+' ingress')}}) {{throw 'VPN DNS policy cleanup incomplete'}}
"#,
        bypass_script(plan, true)
    ))?;
    Ok(())
}
fn driver() -> Result<PathBuf> {
    ensure!(
        format!("{:x}", Sha256::digest(DRIVER)) == DRIVER_SHA,
        "Bundled Wintun hash mismatch"
    );
    let parent = PathBuf::from(std::env::var_os("ProgramFiles").context("Missing ProgramFiles")?)
        .join("Rays Connect VPN");
    std::fs::create_dir_all(&parent)?;
    ensure!(
        !std::fs::symlink_metadata(&parent)?.file_type().is_symlink(),
        "Unsafe driver directory"
    );
    powershell(&format!(
        r#"$p={}; $acl=New-Object System.Security.AccessControl.DirectorySecurity; $acl.SetAccessRuleProtection($true,$false); foreach($sid in @('S-1-5-32-544','S-1-5-18')) {{$identity=New-Object System.Security.Principal.SecurityIdentifier($sid); $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'); $acl.AddAccessRule($rule)}}; $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))); Set-Acl -LiteralPath $p -AclObject $acl"#,
        quote(&parent.to_string_lossy())
    ))?;
    let path = parent.join("wintun-0.14.1-amd64.dll");
    if !path.exists() {
        std::fs::write(&path, DRIVER)?;
    }
    ensure!(
        !std::fs::symlink_metadata(&path)?.file_type().is_symlink()
            && format!("{:x}", Sha256::digest(std::fs::read(&path)?)) == DRIVER_SHA,
        "Installed Wintun hash mismatch"
    );
    Ok(path)
}
fn watcher(plan: &Plan) -> Result<std::process::Child> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--watch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(HIDDEN)
        .spawn()?;
    child
        .stdin
        .take()
        .context("Watchdog input")?
        .write_all(&serde_json::to_vec(plan)?)?;
    let mut ack = [0; 1];
    child
        .stdout
        .take()
        .context("Watchdog output")?
        .read_exact(&mut ack)?;
    ensure!(ack == [1], "Watchdog did not acquire the worker process");
    Ok(child)
}
fn watch() -> Result<()> {
    let mut bytes = Vec::new();
    std::io::stdin().take(32769).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 32768, "Watchdog plan too large");
    let plan: Plan = serde_json::from_slice(&bytes)?;
    plan.config.validate()?;
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, plan.worker) };
    ensure!(!handle.is_null(), "Watchdog cannot watch worker");
    std::io::stdout().write_all(&[1])?;
    std::io::stdout().flush()?;
    unsafe {
        WaitForSingleObject(handle, u32::MAX);
        CloseHandle(handle);
    }
    // Independent elevated cleanup survives a forced worker termination.
    for _ in 0..3 {
        if cleanup(&plan).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    anyhow::bail!("Watchdog could not restore the session network settings")
}
async fn send(writer: &mut tokio::net::tcp::OwnedWriteHalf, status: VpnStatus) -> Result<()> {
    let mut bytes = serde_json::to_vec(&status)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    Ok(())
}

// Only transport hostnames can use this private resolver. Forward through the
// original physical DNS, omitting IPv6 when the physical network cannot carry it.
async fn transport_dns(socket: tokio::net::UdpSocket, plan: Plan) -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType, ResponseCode},
        rr::{RData, RecordType},
    };
    let mut buffer = [0u8; 4096];
    loop {
        let (size, peer) = match socket.recv_from(&mut buffer).await {
            Ok(packet) => packet,
            // Windows reports an ICMP error from a previous UDP reply on the next
            // receive. A client can close/cancel DNS at any time; this is a lost
            // datagram, not failure of the resolver or the whole VPN session.
            Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused) => continue,
            // WSAEMSGSIZE discards an oversized datagram; WSAENETRESET reports
            // an expired UDP packet. Neither invalidates this listening socket.
            Err(error) if matches!(error.raw_os_error(), Some(10040 | 10052)) => continue,
            Err(error) => return Err(error).context("Private transport DNS receive failed"),
        };
        if !peer.ip().is_loopback() {
            continue;
        }
        let Ok(mut query) = Message::from_vec(&buffer[..size]) else {
            continue;
        };
        if query.queries.len() != 1 || query.metadata.message_type != MessageType::Query {
            continue;
        }
        let name = query.queries[0]
            .name()
            .to_utf8()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let allowed = plan
            .config
            .ingress_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&name));
        let no_ipv6 = plan.v6.is_none();
        let mut answer = None;
        if allowed && !(no_ipv6 && query.queries[0].query_type() == RecordType::AAAA) {
            for ip in &plan.physical_dns {
                let attempt = async {
                    let forward = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
                    forward.connect((*ip, 53)).await.ok()?;
                    forward.send(&buffer[..size]).await.ok()?;
                    let mut reply = [0u8; 4096];
                    let len = forward.recv(&mut reply).await.ok()?;
                    let mut parsed = Message::from_vec(&reply[..len]).ok()?;
                    if parsed.metadata.id != query.metadata.id || parsed.queries != query.queries {
                        return None;
                    }
                    if no_ipv6 {
                        parsed.answers.retain(|r| !matches!(r.data, RData::AAAA(_)));
                    }
                    Some(parsed)
                };
                if let Ok(Some(parsed)) =
                    tokio::time::timeout(Duration::from_secs(2), attempt).await
                {
                    answer = Some(parsed);
                    break;
                }
            }
        }
        let response = match answer {
            Some(r) => r,
            None => {
                query.metadata.message_type = MessageType::Response;
                query.metadata.response_code = if !allowed {
                    ResponseCode::Refused
                } else if no_ipv6 && query.queries[0].query_type() == RecordType::AAAA {
                    ResponseCode::NoError
                } else {
                    ResponseCode::ServFail
                };
                query.metadata.recursion_available = true;
                query
            }
        };
        if let Ok(bytes) = response.to_vec() {
            let _ = socket.send_to(&bytes, peer).await;
        }
    }
}
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(15);

fn awake_time() -> Result<Duration> {
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
    let mut ticks = 0;
    // SAFETY: ticks is a valid writable u64 for the duration of the call.
    ensure!(
        unsafe { QueryUnbiasedInterruptTime(&mut ticks) } != 0,
        "Windows could not read the awake timer"
    );
    Ok(Duration::from_micros(ticks / 10))
}

async fn supervise_desktop(
    reader: impl tokio::io::AsyncRead + Unpin,
    now: impl Fn() -> Result<Duration>,
) -> Result<()> {
    let mut lines = BufReader::new(reader).lines();
    let mut last_ping = now()?;
    let mut remaining = HEARTBEAT_TIMEOUT;
    loop {
        match tokio::time::timeout(remaining, lines.next_line()).await {
            Ok(line) => match line?.as_deref() {
                Some("ping") => {
                    last_ping = now()?;
                    remaining = HEARTBEAT_TIMEOUT;
                }
                Some("stop") => return Ok(()),
                Some(_) => anyhow::bail!("Invalid Windows VPN control message"),
                None => anyhow::bail!("Windows VPN control channel closed"),
            },
            Err(_) => {
                // The runtime timer may fire before the desktop resumes. Only
                // charge time spent awake against the original heartbeat budget.
                remaining = HEARTBEAT_TIMEOUT.saturating_sub(now()?.saturating_sub(last_ping));
                ensure!(!remaining.is_zero(), "Windows VPN desktop heartbeat timed out");
            }
        }
    }
}

async fn run(path: &Path) -> Result<()> {
    let bytes = std::fs::read(path)?;
    ensure!(bytes.len() <= 32768, "Session config too large");
    let config: SessionConfig = serde_json::from_slice(&bytes)?;
    config.validate()?;
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(config.control),
    )
    .await??;
    let (reader, mut writer) = stream.into_split();
    writer
        .write_all(format!("{}\n", config.token).as_bytes())
        .await?;
    let prepared = (|| -> Result<_> {
        let plan = snapshot(config.clone())?;
        let driver = driver()?;
        let guard = watcher(&plan)?;
        Ok((plan, driver, guard))
    })();
    let (plan, driver, mut guard) = match prepared {
        Ok(p) => p,
        Err(e) => {
            let _ = send(
                &mut writer,
                VpnStatus {
                    state: "failed".into(),
                    error: Some(e.to_string()),
                    ..Default::default()
                },
            )
            .await;
            return Err(e);
        }
    };
    let cancel = CancellationToken::new();
    let outcome=async {
        let dns_socket=tokio::net::UdpSocket::bind("127.0.0.2:53").await.context("Private transport DNS resolver is unavailable")?;
        let mut dns_task=tokio::spawn(transport_dns(dns_socket,plan.clone()));
        let mut tun_config=tun::Configuration::default();
        tun_config.tun_name(config.adapter()).address((10,203,254,2)).netmask((255,255,255,0)).mtu(1400).up();
        tun_config.platform_config(|c|{c.wintun_file(driver.as_os_str());c.device_guid(config.session.as_u128());});
        let device=tun::create_as_async(&tun_config)?;
        // Preserve destination names through SOCKS, just as the working SOCKS client does.
        // Local DNS returns session-scoped synthetic addresses; the exit resolves the name.
        // This avoids a separate encrypted TCP connection for every Windows DNS query.
        let args=tun2proxy::Args{setup:false,dns:tun2proxy::ArgDns::Virtual,dns_addr:plan.config.dns,ipv6_enabled:config.ipv6_egress,max_sessions:512,tcp_mss:Some(1360),..Default::default()};
        let c=cancel.clone();let mut engine=tokio::spawn(tun2proxy::run(device,1400,args,c));
        let plan_clone=plan.clone();
        let setup=tokio::task::spawn_blocking(move||configure(&plan_clone)).await?;
        if let Err(e)=setup {cancel.cancel();let _=tokio::time::timeout(Duration::from_secs(15),&mut engine).await;engine.abort();return Err(e)}
        send(&mut writer,VpnStatus{state:"running".into(),cleanup_pending:true,socks_ready:true,interface:Some(config.adapter()),error:None}).await?;
        let result = tokio::select! {
            result = &mut dns_task => result.map_err(anyhow::Error::from).and_then(|r| r),
            result = &mut engine => result.map_err(anyhow::Error::from).and_then(|r| r.map(|_| ()).map_err(anyhow::Error::from)),
            result = supervise_desktop(reader, awake_time) => result,
        };
        cancel.cancel();
        if !engine.is_finished()
            && tokio::time::timeout(Duration::from_secs(15), &mut engine).await.is_err()
        {
            engine.abort();
            let _ = engine.await;
        }
        result
    }.await;
    cancel.cancel();
    let plan_clone = plan.clone();
    let cleanup_result = tokio::task::spawn_blocking(move || cleanup(&plan_clone)).await?;
    let error = cleanup_result
        .as_ref()
        .err()
        .or(outcome.as_ref().err())
        .map(ToString::to_string);
    let _ = send(
        &mut writer,
        VpnStatus {
            state: if cleanup_result.is_err() {
                "cleanup_pending"
            } else if outcome.is_err() {
                "failed"
            } else {
                "stopped"
            }
            .into(),
            cleanup_pending: cleanup_result.is_err(),
            socks_ready: true,
            interface: None,
            error,
        },
    )
    .await;
    // The watchdog exits after this worker, and repeats ownership-scoped cleanup.
    let _ = guard.try_wait();
    cleanup_result?;
    outcome
}
pub fn entry() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 2 && args[1] == "--watch" {
        return watch();
    }
    ensure!(
        args.len() == 3 && args[1] == "--session",
        "Expected --session CONFIG"
    );
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(Path::new(&args[2])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::{Message, Query, ResponseCode}, rr::{Name, RecordType}};

    #[tokio::test(start_paused = true)]
    async fn heartbeat_survives_suspend_and_resumes_before_stop() {
        let (reader, mut desktop) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        // The runtime timer advances across suspend, but Windows has only
        // been awake for two seconds when the first timer fires.
        let awake = || Ok(start.elapsed().saturating_sub(Duration::from_secs(13)));
        let (result, _) = tokio::join!(
            supervise_desktop(reader, awake),
            async {
                tokio::time::sleep(Duration::from_secs(16)).await;
                desktop.write_all(b"ping\n").await.unwrap();
                tokio::time::sleep(Duration::from_secs(13)).await;
                desktop.write_all(b"stop\n").await.unwrap();
            }
        );
        result.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_does_not_reset_the_full_deadline_after_resume() {
        let (reader, _desktop) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        let awake = || Ok(start.elapsed().saturating_sub(Duration::from_secs(5)));
        let error = supervise_desktop(reader, awake).await.unwrap_err();
        assert!(error.to_string().contains("heartbeat"));
        assert_eq!(start.elapsed(), HEARTBEAT_TIMEOUT + Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_distinguishes_explicit_stop_from_lost_control() {
        let start = tokio::time::Instant::now();
        supervise_desktop(&b"stop\n"[..], awake_time).await.unwrap();
        assert!(supervise_desktop(&b"ping\n"[..], awake_time).await.is_err());
        assert!(supervise_desktop(&b"invalid\n"[..], awake_time).await.is_err());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[test]
    fn powershell_failures_are_readable_instead_of_clixml() {
        let error = powershell("throw 'A DNS policy conflict needs attention.'").unwrap_err().to_string();
        assert_eq!(error, "Windows network setup: A DNS policy conflict needs attention.");
        assert!(!error.contains("CLIXML"));
        assert!(!error.contains("_x000D_"));
        assert_eq!(powershell("@{ok=$true} | ConvertTo-Json -Compress").unwrap(), "{\"ok\":true}");
    }

    #[test]
    fn policy_snapshot_handles_windows_rules_and_dnssec_only_rules() {
        let mock = r#"
function Get-DnsClientNrptRule { [pscustomobject]@{Namespace=@('fe3cr.delivery.mp.microsoft.com');NameServers=[System.Net.IPAddress]::Parse('162.159.36.2')} }
function Get-DnsClientNrptPolicy { [pscustomobject]@{Namespace='.secure.example';NameServers=$null} }
"#;
        let json = powershell(&format!("{mock}\n{DNS_POLICY_SNAPSHOT}\nConvertTo-Json -InputObject @($policies) -Compress -Depth 5")).unwrap();
        let policies: Vec<DnsPolicy> = serde_json::from_str(&json).unwrap();
        assert_eq!(policies.len(), 2);
        assert_eq!(policies[0].servers, vec!["162.159.36.2".parse::<IpAddr>().unwrap()]);
        assert!(policies[1].servers.is_empty());
        assert!(validate_dns_policies(&policies, &["rays.example.net".into()], &[]).is_ok());
        let empty = powershell(&format!("function Get-DnsClientNrptRule {{}}; function Get-DnsClientNrptPolicy {{}}; {DNS_POLICY_SNAPSHOT}; ConvertTo-Json -InputObject @($policies) -Compress")).unwrap();
        assert_eq!(empty, "[]");
    }

    #[tokio::test]
    async fn transport_dns_survives_a_client_closing_before_the_reply() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let plan = Plan {
            config: SessionConfig {control:"127.0.0.1:1234".parse().unwrap(),token:"ab".repeat(32),session:uuid::Uuid::new_v4(),ingress:vec!["203.0.113.1".parse().unwrap()],ingress_names:vec!["connect.example.net".into()],dns:"1.1.1.1".parse().unwrap(),ipv6_egress:false,physical_interface:None},
            v4:Gateway{index:1,next:"192.0.2.1".parse().unwrap()},v6:None,physical_dns:vec![],worker:1,
        };
        let mut query = Message::new(43,hickory_proto::op::MessageType::Query,hickory_proto::op::OpCode::Query);
        query.add_query(Query::query(Name::from_ascii("unrelated.example.net.").unwrap(),RecordType::A));
        let bytes = query.to_vec().unwrap();
        let gone = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        gone.send_to(&bytes,address).await.unwrap();
        drop(gone); // The resolver's reply produces a Windows UDP ICMP port-unreachable error.
        let task = tokio::spawn(transport_dns(socket,plan));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!task.is_finished(), "one closed DNS client must not terminate the VPN resolver");
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&bytes,address).await.unwrap();
        let mut reply = [0;4096];
        let (len,_) = tokio::time::timeout(Duration::from_secs(2),client.recv_from(&mut reply)).await.unwrap().unwrap();
        assert_eq!(Message::from_vec(&reply[..len]).unwrap().metadata.response_code,ResponseCode::Refused);
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn transport_dns_rejects_unrelated_names_and_omits_unroutable_ipv6() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let plan = Plan {
            config: SessionConfig {control:"127.0.0.1:1234".parse().unwrap(),token:"ab".repeat(32),session:uuid::Uuid::new_v4(),ingress:vec!["203.0.113.1".parse().unwrap()],ingress_names:vec!["connect.example.net".into()],dns:"1.1.1.1".parse().unwrap(),ipv6_egress:false,physical_interface:None},
            v4:Gateway{index:1,next:"192.0.2.1".parse().unwrap()},v6:None,physical_dns:vec![],worker:1,
        };
        let task = tokio::spawn(transport_dns(socket,plan));
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(address).await.unwrap();
        for (name,kind,code) in [("unrelated.example.net",RecordType::A,ResponseCode::Refused),("connect.example.net",RecordType::AAAA,ResponseCode::NoError)] {
            let mut query = Message::new(42,hickory_proto::op::MessageType::Query,hickory_proto::op::OpCode::Query);
            query.add_query(Query::query(Name::from_ascii(format!("{name}.")).unwrap(),kind));
            client.send(&query.to_vec().unwrap()).await.unwrap();
            let mut reply = [0;4096];
            let len = tokio::time::timeout(Duration::from_secs(2),client.recv(&mut reply)).await.unwrap().unwrap();
            let response = Message::from_vec(&reply[..len]).unwrap();
            assert_eq!(response.metadata.response_code,code);
            assert!(response.answers.is_empty());
            assert_eq!(response.queries,query.queries);
        }
        task.abort();
        let _ = task.await;
    }
}
