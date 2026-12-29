//! App-owned setup with a system authorization prompt; never handles an administrator password.
use super::RoutingRules;
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    io::{Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    path::PathBuf,
    time::Duration,
};
use tauri::Manager;

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EgressContext {
    pub interface: String,
    pub dns_servers: Vec<IpAddr>,
}

pub async fn activate(
    state: &super::ClientState,
    app: &tauri::AppHandle,
    urls: Vec<String>,
    rules: RoutingRules,
) -> Result<Option<EgressContext>, String> {
    let helper = app
        .path()
        .resource_dir()
        .map_err(|_| "Packaged VPN resources are unavailable")?
        .join("rays-macos-vpn");
    let owned_app = app.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare(&owned_app, helper, urls, rules))
        .await
        .map_err(|_| "VPN setup task failed")??;
    let context = prepared.context.clone();
    // Existing SOCKS carriers predate the captured physical interface. Replace
    // them before installing routes so they cannot follow the new TUN default.
    let result = async {
        let previous = state.inner.lock().await.handle.take();
        if let Some(handle) = previous {
            handle.stop().await.map_err(|error| error.to_string())?;
        }
        super::connect_client(state, app).await?;
        tokio::task::spawn_blocking(move || {
            preflight()?;
            authorize(&prepared.helper, &prepared.args)
        }).await.map_err(|_| "VPN authorization task failed")?
    }.await;
    if result.is_err() {
        rays_network::mac_egress::clear_context();
    }
    result?;
    Ok(context)
}

struct PreparedVpn {
    helper: PathBuf,
    args: Vec<String>,
    context: Option<EgressContext>,
}

fn prepare(
    app: &tauri::AppHandle,
    helper: PathBuf,
    urls: Vec<String>,
    rules: RoutingRules,
) -> Result<PreparedVpn, String> {
    verify_helper(&helper)?;
    let peers = ingress_addresses(app, &urls)?;
    let direct_routes = macos_direct_routes(&rules)?;
    let virtual_dns = uses_virtual_dns(&rules);
    let mut args = vec![
        "--socks".into(),
        "127.0.0.1:1080".into(),
        "--dns".into(),
        "1.1.1.1".into(),
        "--ingress-peer".into(),
    ];
    args.extend(peers.iter().map(ToString::to_string));
    for route in direct_routes {
        args.push("--direct-route".into());
        args.push(route);
    }
    args.extend(["--virtual-dns".into(), virtual_dns.to_string()]);
    args.extend(["--ipv6".into(), "true".into()]);
    let output = std::process::Command::new(&helper)
        .arg("plan")
        .args(&args)
        .output()
        .map_err(|_| "Could not prepare the VPN route plan")?;
    if !output.status.success() || output.stdout.len() > 128 * 1024 {
        return Err("Could not prepare a fresh VPN route plan".into());
    }
    let plan: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|_| "The VPN route plan is invalid")?;
    let digest = plan["plan_sha256"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("The VPN route approval is invalid")?;
    let egress_context = if virtual_dns {
        let interface = plan["plan"]["physical_ipv4"]["interface"]
            .as_str()
            .filter(|interface| !interface.is_empty() && interface.len() <= 32)
            .ok_or("The physical network interface is unavailable")?
            .to_owned();
        let dns_servers: Vec<IpAddr> = serde_json::from_value(plan["plan"]["dns_before"].clone())
            .map_err(|_| "The physical DNS resolver list is invalid")?;
        let context = EgressContext {
            interface,
            dns_servers,
        };
        rays_network::mac_egress::set_context(Some(rays_network::mac_egress::Context {
            interface: context.interface.clone(),
            dns_servers: context.dns_servers.clone(),
        }))
        .map_err(|_| "Could not prepare direct-domain routing")?;
        Some(context)
    } else {
        rays_network::mac_egress::clear_context();
        None
    };
    args.extend([
        "--approved-digest".into(),
        digest.into(),
        "--ui-pid".into(),
        std::process::id().to_string(),
        "--ui-uid".into(),
        unsafe { libc::getuid() }.to_string(),
        "--ui-gid".into(),
        unsafe { libc::getgid() }.to_string(),
    ]);
    args.insert(0, "install".into());
    Ok(PreparedVpn { helper, args, context: egress_context })
}

pub fn persist_egress_context(
    app: &tauri::AppHandle,
    context: &EgressContext,
) -> Result<(), String> {
    let path = super::client_preferences_path(app)?.with_file_name("macos-egress.json");
    super::write_private_file(
        &path,
        &serde_json::to_vec(context).map_err(|_| "Could not save direct-domain routing")?,
    )
}

pub fn restore_egress_context(app: &tauri::AppHandle) -> Result<(), String> {
    let status = super::macos_vpn_ipc::status_blocking();
    if !status
        .as_ref()
        .is_ok_and(|status| status.state == super::macos_vpn_ipc::HelperState::Running)
    {
        rays_network::mac_egress::clear_context();
        if status.is_ok_and(|status| status.state == super::macos_vpn_ipc::HelperState::Stopped) {
            return clear_egress_context(app);
        }
        return Ok(());
    }
    let path = super::client_preferences_path(app)?.with_file_name("macos-egress.json");
    super::validate_private_path(&path, false)?;
    let metadata = std::fs::metadata(&path).map_err(|error| error.to_string())?;
    if metadata.len() > 16 * 1024 {
        return Err("Direct-domain routing context is too large".into());
    }
    let context: EgressContext =
        serde_json::from_slice(&std::fs::read(path).map_err(|error| error.to_string())?)
            .map_err(|_| "Direct-domain routing context is invalid")?;
    validate_egress_context(&context)?;
    rays_network::mac_egress::set_context(Some(rays_network::mac_egress::Context {
        interface: context.interface,
        dns_servers: context.dns_servers,
    }))
    .map_err(|_| "Could not restore direct-domain routing".to_owned())
}

pub fn clear_egress_context(app: &tauri::AppHandle) -> Result<(), String> {
    rays_network::mac_egress::clear_context();
    let path = super::client_preferences_path(app)?.with_file_name("macos-egress.json");
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
            super::validate_private_path(&path, false)?;
            std::fs::remove_file(path).map_err(|error| error.to_string())
        }
        Ok(_) => Err("Direct-domain routing context path is unsafe".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn validate_egress_context(context: &EgressContext) -> Result<(), String> {
    if context.interface.is_empty()
        || context.interface.len() > 32
        || !context
            .interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || context.dns_servers.len() > 16
        || context
            .dns_servers
            .iter()
            .any(|address| address.is_unspecified() || address.is_multicast())
    {
        return Err("Direct-domain routing context is invalid".into());
    }
    Ok(())
}

fn macos_direct_routes(rules: &RoutingRules) -> Result<Vec<String>, String> {
    use rays_network::routing::BypassRule;
    let mut routes = std::collections::BTreeSet::new();
    for rule in &rules.bypass {
        let route = match rule {
            BypassRule::Ip { address } => {
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                format!("{address}/{prefix}")
            }
            BypassRule::Cidr { network, prefix } => {
                format!("{network}/{prefix}")
            }
            BypassRule::DomainExact { .. } | BypassRule::DomainSuffix { .. } => continue,
        };
        if route == "0.0.0.0/0" || route == "::/0" {
            return Err("Default-route direct bypass is not allowed".into());
        }
        routes.insert(route);
    }
    Ok(routes.into_iter().collect())
}

fn uses_virtual_dns(rules: &RoutingRules) -> bool {
    rules.bypass.iter().any(|rule| {
        matches!(
            rule,
            rays_network::BypassRule::DomainExact { .. }
                | rays_network::BypassRule::DomainSuffix { .. }
        )
    })
}

fn verify_helper(helper: &std::path::Path) -> Result<(), String> {
    let metadata = std::fs::symlink_metadata(helper)
        .map_err(|_| "The bundled VPN helper is missing. Reinstall Rays Connect.")?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 32 * 1024 * 1024
    {
        return Err("The bundled VPN helper is invalid".into());
    }
    let bytes = std::fs::read(helper).map_err(|_| "Could not verify the bundled VPN helper")?;
    if format!("{:x}", Sha256::digest(&bytes)) != env!("RAYS_VPN_HELPER_SHA256") {
        return Err("The bundled VPN helper failed integrity verification".into());
    }
    Ok(())
}

pub async fn recover(app: &tauri::AppHandle) -> Result<(), String> {
    let helper = app
        .path()
        .resource_dir()
        .map_err(|_| "Packaged VPN resources are unavailable")?
        .join("rays-macos-vpn");
    tokio::task::spawn_blocking(move || {
        verify_helper(&helper)?;
        authorize(
            &helper,
            &[
                "recover".into(),
                "--ui-uid".into(),
                unsafe { libc::getuid() }.to_string(),
                "--ui-gid".into(),
                unsafe { libc::getgid() }.to_string(),
            ],
        )
    })
    .await
    .map_err(|_| "VPN recovery task failed")?
}

pub fn startup_error() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let path = "/var/run/rays-macos-vpn-control/startup-error";
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() > 4096
    {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

type IngressAddresses = (Vec<IpAddr>, std::collections::BTreeMap<String, Vec<IpAddr>>);

fn resolve_ingress(urls: &[String]) -> Result<IngressAddresses, String> {
    let mut peers = std::collections::BTreeSet::new();
    let mut hosts = std::collections::BTreeMap::<String, Vec<IpAddr>>::new();
    for text in urls {
        let url = url::Url::parse(text).map_err(|_| "Invalid VPN endpoint")?;
        let host = url
            .host_str()
            .ok_or("VPN endpoint has no hostname")?
            .trim_matches(['[', ']']);
        for address in (host, url.port().unwrap_or(443))
            .to_socket_addrs()
            .map_err(|_| "Could not resolve the server ingress. Check your network.")?
        {
            let ip = address.ip();
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return Err("VPN needs a public server ingress".into());
            }
            peers.insert(ip);
            let addresses = hosts.entry(host.to_ascii_lowercase()).or_default();
            if !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
    }
    if peers.is_empty() || peers.len() > 16 {
        return Err("VPN requires one to sixteen resolved ingress addresses".into());
    }
    Ok((peers.into_iter().collect(), hosts))
}

fn ingress_addresses(app: &tauri::AppHandle, urls: &[String]) -> Result<Vec<IpAddr>, String> {
    let (peers, hosts) = resolve_ingress(urls)?;
    rays_network::ingress_dns::pin(hosts.clone()).map_err(|e| e.to_string())?;
    let path = super::client_preferences_path(app)?.with_file_name("ingress-dns.json");
    super::write_private_file(
        &path,
        &serde_json::to_vec(&hosts).map_err(|e| e.to_string())?,
    )?;
    Ok(peers)
}

pub fn restore_ingress_cache(app: &tauri::AppHandle) -> Result<(), String> {
    if !super::macos_vpn_ipc::status_blocking()
        .is_ok_and(|status| status.state == super::macos_vpn_ipc::HelperState::Running)
    {
        rays_network::ingress_dns::clear();
        return Ok(());
    }
    let path = super::client_preferences_path(app)?.with_file_name("ingress-dns.json");
    super::validate_private_path(&path, false)?;
    let metadata = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if metadata.len() > 16 * 1024 {
        return Err("Ingress cache is too large".into());
    }
    let hosts = serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|_| "Invalid ingress cache")?;
    rays_network::ingress_dns::pin(hosts).map_err(|e| e.to_string())
}

fn read_exact(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; n];
    stream
        .read_exact(&mut bytes)
        .map_err(|_| "Tunnel DNS check did not complete")?;
    Ok(bytes)
}
fn preflight() -> Result<(), String> {
    let proxy = reqwest::Proxy::all("socks5h://127.0.0.1:1080")
        .map_err(|_| "Could not prepare tunnel check")?;
    let client = reqwest::blocking::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| "Could not prepare tunnel check")?;
    let response = client
        .get("https://example.com/")
        .send()
        .map_err(|_| "The encrypted tunnel is unreachable. VPN routes were not changed.")?;
    if !response.status().is_success() {
        return Err("The encrypted tunnel check failed. VPN routes were not changed.".into());
    }
    let mut stream =
        TcpStream::connect_timeout(&"127.0.0.1:1080".parse().unwrap(), Duration::from_secs(10))
            .map_err(|_| "Local proxy is unavailable")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "DNS check unavailable")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| "DNS check unavailable")?;
    stream
        .write_all(&[5, 1, 0])
        .map_err(|_| "DNS check unavailable")?;
    if read_exact(&mut stream, 2)? != [5, 0] {
        return Err("Tunnel DNS negotiation failed".into());
    }
    stream
        .write_all(&[5, 1, 0, 1, 1, 1, 1, 1, 0, 53])
        .map_err(|_| "DNS check unavailable")?;
    let header = read_exact(&mut stream, 4)?;
    if header[..3] != [5, 0, 0] {
        return Err("Tunnel DNS resolver is unreachable. VPN routes were not changed.".into());
    }
    match header[3] {
        1 => {
            read_exact(&mut stream, 4)?;
        }
        4 => {
            read_exact(&mut stream, 16)?;
        }
        3 => {
            let n = read_exact(&mut stream, 1)?[0];
            read_exact(&mut stream, n as usize)?;
        }
        _ => return Err("Invalid DNS tunnel response".into()),
    }
    read_exact(&mut stream, 2)?;
    let query =
        b"\x72\x63\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .and_then(|_| stream.write_all(query))
        .map_err(|_| "Tunnel DNS request failed")?;
    let len = read_exact(&mut stream, 2)?;
    let n = u16::from_be_bytes([len[0], len[1]]) as usize;
    if !(12..=4096).contains(&n) {
        return Err("Invalid tunnel DNS response length".into());
    }
    let answer = read_exact(&mut stream, n)?;
    if answer[..2] != [0x72, 0x63]
        || answer[2] & 0x80 == 0
        || answer[3] & 15 != 0
        || u16::from_be_bytes([answer[6], answer[7]]) == 0
    {
        return Err("Tunnel DNS validation failed. VPN routes were not changed.".into());
    }
    Ok(())
}

#[repr(C)]
struct AuthorizationItem {
    name: *const libc::c_char,
    value_length: usize,
    value: *mut libc::c_void,
    flags: u32,
}
#[repr(C)]
struct AuthorizationItems {
    count: u32,
    items: *mut AuthorizationItem,
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn AuthorizationCreate(
        rights: *const libc::c_void,
        environment: *const libc::c_void,
        flags: u32,
        authorization: *mut *mut libc::c_void,
    ) -> i32;
    fn AuthorizationCopyRights(
        authorization: *mut libc::c_void,
        rights: *const AuthorizationItems,
        environment: *const libc::c_void,
        flags: u32,
        authorized: *mut *mut libc::c_void,
    ) -> i32;
    fn AuthorizationExecuteWithPrivileges(
        authorization: *mut libc::c_void,
        executable: *const libc::c_char,
        flags: u32,
        arguments: *mut *mut libc::c_char,
        pipe: *mut *mut libc::FILE,
    ) -> i32;
    fn AuthorizationFree(authorization: *mut libc::c_void, flags: u32) -> i32;
}
struct AuthorizationSession(*mut libc::c_void);
// Authorization Services references are process-scoped; access is serialized by this mutex.
unsafe impl Send for AuthorizationSession {}
impl Drop for AuthorizationSession {
    fn drop(&mut self) {
        unsafe {
            AuthorizationFree(self.0, 1 << 3);
        }
    }
}
static AUTHORIZATION: std::sync::Mutex<Option<AuthorizationSession>> = std::sync::Mutex::new(None);

pub fn release_authorization() {
    if let Ok(mut current) = AUTHORIZATION.lock() {
        current.take();
    }
}

fn authorize(helper: &std::path::Path, args: &[String]) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let executable =
        CString::new(helper.as_os_str().as_bytes()).map_err(|_| "Invalid bundled helper path")?;
    let strings: Vec<CString> = args
        .iter()
        .map(|s| CString::new(s.as_str()))
        .collect::<Result<_, _>>()
        .map_err(|_| "Invalid VPN setup argument")?;
    let mut argv: Vec<*mut libc::c_char> = strings.iter().map(|s| s.as_ptr().cast_mut()).collect();
    argv.push(std::ptr::null_mut());
    let mut session = AUTHORIZATION
        .lock()
        .map_err(|_| "VPN authorization state is unavailable")?;
    let mut pipe = std::ptr::null_mut();
    // This unsigned local build uses the system's legacy Authorization Services bridge.
    // Only the bundled, digest-verified, fixed-purpose installer can be executed.
    // No shell, password capture, setuid bit or general command API is exposed.
    unsafe {
        if session.is_none() {
            let mut authorization = std::ptr::null_mut();
            if AuthorizationCreate(std::ptr::null(), std::ptr::null(), 0, &mut authorization) != 0 {
                return Err("macOS administrator authorization is unavailable".into());
            }
            *session = Some(AuthorizationSession(authorization));
        }
        let authorization = session.as_ref().expect("created authorization").0;
        let mut right = AuthorizationItem {
            name: c"system.privilege.admin".as_ptr(),
            value_length: 0,
            value: std::ptr::null_mut(),
            flags: 0,
        };
        let rights = AuthorizationItems {
            count: 1,
            items: &mut right,
        };
        let status = AuthorizationCopyRights(
            authorization,
            &rights,
            std::ptr::null(),
            1 | 2 | 16,
            std::ptr::null_mut(),
        );
        if status != 0 {
            session.take();
            return if status == -60006 {
                Err("VPN setup was cancelled. Your system routes were not changed.".into())
            } else {
                Err(format!("macOS declined VPN authorization ({status})"))
            };
        }
        let result = AuthorizationExecuteWithPrivileges(
            authorization,
            executable.as_ptr(),
            0,
            argv.as_mut_ptr(),
            &mut pipe,
        );
        let mut receipt = Vec::new();
        if !pipe.is_null() {
            let mut buffer = [0u8; 1024];
            while receipt.len() <= 8192 {
                if libc::fgets(buffer.as_mut_ptr().cast(), buffer.len() as i32, pipe).is_null() {
                    break;
                }
                let line = std::ffi::CStr::from_ptr(buffer.as_ptr().cast()).to_bytes();
                receipt.extend_from_slice(line);
                if line.ends_with(b"\n") {
                    break;
                }
            }
            libc::fclose(pipe);
        }
        match result {
            0 if receipt.len() <= 8192
                && (String::from_utf8_lossy(&receipt).contains(
                    "Installed verified Rays VPN helper and started the approved session",
                ) || String::from_utf8_lossy(&receipt)
                    .contains("Owned route and DNS state recovered")) =>
            {
                Ok(())
            }
            0 => {
                let message = String::from_utf8_lossy(&receipt);
                if let Some(error) = message
                    .lines()
                    .find_map(|line| line.strip_prefix("RAYS_SETUP_ERROR: "))
                {
                    Err(format!(
                        "VPN setup: {}",
                        error.chars().take(512).collect::<String>()
                    ))
                } else {
                    Err("VPN installation did not finish. Check your network and retry Start VPN; system activation is not confirmed.".into())
                }
            }
            -60006 => Err("VPN setup was cancelled. Your system routes were not changed.".into()),
            _ => Err(format!(
                "macOS declined VPN setup (authorization status {result}). Retry Start VPN."
            )),
        }
    }
}

#[cfg(test)]
mod direct_route_tests {
    use super::*;
    use rays_network::BypassRule;

    #[test]
    fn numeric_rules_become_canonical_helper_routes() {
        let rules = RoutingRules {
            bypass: vec![
                BypassRule::Ip {
                    address: "192.0.2.9".parse().unwrap(),
                },
                BypassRule::Cidr {
                    network: "2001:db8:abcd::".parse().unwrap(),
                    prefix: 48,
                },
            ],
        };
        assert_eq!(
            macos_direct_routes(&rules).unwrap(),
            vec!["192.0.2.9/32", "2001:db8:abcd::/48"]
        );
    }

    #[test]
    fn domain_rules_use_virtual_dns_and_do_not_become_kernel_routes() {
        let domain = RoutingRules {
            bypass: vec![
                BypassRule::DomainExact {
                    domain: "corp.example".into(),
                },
                BypassRule::DomainSuffix {
                    domain: "internal.example".into(),
                },
            ],
        };
        assert!(uses_virtual_dns(&domain));
        assert!(macos_direct_routes(&domain).unwrap().is_empty());
        assert!(!uses_virtual_dns(&RoutingRules::default()));
        let default = RoutingRules {
            bypass: vec![BypassRule::Cidr {
                network: "0.0.0.0".parse().unwrap(),
                prefix: 0,
            }],
        };
        assert!(macos_direct_routes(&default)
            .unwrap_err()
            .contains("Default-route"));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_local_and_missing_ingress_before_authorization() {
        assert!(super::resolve_ingress(&[]).is_err());
        assert!(super::resolve_ingress(&["wss://127.0.0.1/ws".into()]).is_err());
        assert!(super::resolve_ingress(&["not a url".into()]).is_err());
    }
}
