//! Transactional route and resolver ownership.

use std::{
    fs,
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{DnsSetting, Error as PlanError, RoutePlan, Snapshot};

const MAX_JOURNAL_BYTES: u64 = 256 * 1024;
const MAX_JOURNAL_ROUTES: usize = 300;
const MAX_JOURNAL_SERVICE_BYTES: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RouteTarget {
    pub gateway: Option<IpAddr>,
    pub interface: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct OwnedRoute {
    destination: IpNet,
    #[serde(default)]
    scope: Option<String>,
    previous: Option<RouteTarget>,
    installed: RouteTarget,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Journal {
    schema_version: u8,
    tunnel_interface: String,
    routes: Vec<OwnedRoute>,
    network_service: String,
    dns: Option<OwnedDns>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct OwnedDns {
    previous: DnsSetting,
    installed: DnsSetting,
}

#[derive(Debug, Error)]
pub enum RouteError {
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error("route plan is stale; physical route or DNS state changed")]
    StalePlan,
    #[error("route ownership journal already exists: {0}")]
    ExistingJournal(PathBuf),
    #[error("route conflict for {0}; leaving the live route untouched")]
    Conflict(String),
    #[error("route backend failed: {0}")]
    Backend(String),
    #[error("route journal failed: {0}")]
    Journal(String),
}

/// Injectable route operations allow the ordering and recovery protocol to be tested without
/// touching a machine's live routing table.
pub trait RouteBackend {
    fn get(&mut self, destination: &IpNet) -> Result<Option<RouteTarget>, String>;
    fn add(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String>;
    fn change(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String>;
    fn delete(&mut self, destination: &IpNet) -> Result<(), String>;
    fn get_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
    ) -> Result<Option<RouteTarget>, String> {
        match scope {
            None => self.get(destination),
            Some(_) => Err("backend does not support interface-scoped routes".to_owned()),
        }
    }
    fn add_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
        target: &RouteTarget,
    ) -> Result<(), String> {
        match scope {
            None => self.add(destination, target),
            Some(_) => Err("backend does not support interface-scoped routes".to_owned()),
        }
    }
    fn change_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
        target: &RouteTarget,
    ) -> Result<(), String> {
        match scope {
            None => self.change(destination, target),
            Some(_) => Err("backend does not support interface-scoped routes".to_owned()),
        }
    }
    fn delete_scoped(&mut self, destination: &IpNet, scope: Option<&str>) -> Result<(), String> {
        match scope {
            None => self.delete(destination),
            Some(_) => Err("backend does not support interface-scoped routes".to_owned()),
        }
    }
    fn get_dns(&mut self, service: &str) -> Result<DnsSetting, String>;
    fn set_dns(&mut self, service: &str, setting: &DnsSetting) -> Result<(), String>;
}

pub fn apply_plan<B: RouteBackend>(
    plan: &RoutePlan,
    interface: &str,
    fresh_snapshot: &Snapshot,
    journal_path: &Path,
    backend: &mut B,
) -> Result<(), RouteError> {
    if !valid_utun_name(interface) || !matches_snapshot(plan, fresh_snapshot) {
        return Err(RouteError::StalePlan);
    }
    if !plan
        .default_routes
        .iter()
        .any(|route| route.family == "IPv6")
    {
        return Err(RouteError::Plan(PlanError::Ipv6CaptureRequired));
    }
    if backend
        .get_dns(&plan.network_service)
        .map_err(RouteError::Backend)?
        != plan.dns_setting
    {
        return Err(RouteError::StalePlan);
    }
    if journal_path.exists() {
        return Err(RouteError::ExistingJournal(journal_path.to_owned()));
    }

    let mut routes = Vec::new();
    for action in plan
        .bypass_routes
        .iter()
        .chain(&plan.direct_routes)
        .chain(&plan.default_routes)
    {
        let installed = if action.interface == "<allocated-utun>" {
            RouteTarget {
                gateway: (action.gateway != IpAddr::V4("0.0.0.0".parse().unwrap())
                    && action.gateway != IpAddr::V6("::".parse().unwrap()))
                .then_some(action.gateway),
                interface: interface.to_owned(),
            }
        } else {
            RouteTarget {
                gateway: Some(action.gateway),
                interface: action.interface.clone(),
            }
        };
        let previous = backend
            .get_scoped(&action.destination, action.scope.as_deref())
            .map_err(RouteError::Backend)?;
        if previous.as_ref() == Some(&installed) {
            continue;
        }
        let is_user_direct = plan
            .direct_routes
            .iter()
            .any(|direct| direct.destination == action.destination);
        if is_user_direct
            && previous.as_ref().is_some_and(|current| {
                current.interface == action.interface
                    && (current.gateway.is_none() || current.gateway == Some(action.gateway))
            })
        {
            // A connected route already sends this destination over the selected physical
            // interface. Leave the OS-owned entry alone and out of our recovery journal.
            continue;
        }
        if action.destination.prefix_len() != 0 && previous.is_some() {
            return Err(RouteError::Conflict(action.destination.to_string()));
        }
        if action.destination.prefix_len() == 0 && action.scope.is_some() {
            let expected = if action.family == "IPv4" {
                plan.physical_scoped_ipv4.as_ref()
            } else {
                plan.physical_scoped_ipv6.as_ref()
            };
            let baseline = expected.map(|route| RouteTarget {
                gateway: Some(route.gateway),
                interface: route.interface.clone(),
            });
            if previous != baseline {
                return Err(RouteError::StalePlan);
            }
            if previous.is_some() {
                return Err(RouteError::Conflict(format!(
                    "interface-scoped route {} on {}",
                    action.destination,
                    action.scope.as_deref().unwrap_or_default()
                )));
            }
        } else if action.destination.prefix_len() == 0 {
            let expected = if action.family == "IPv4" {
                Some(&plan.physical_ipv4)
            } else {
                plan.physical_ipv6.as_ref()
            };
            match expected {
                Some(expected) => {
                    let baseline = RouteTarget {
                        gateway: Some(expected.gateway),
                        interface: expected.interface.clone(),
                    };
                    if previous.as_ref() != Some(&baseline) {
                        return Err(RouteError::StalePlan);
                    }
                }
                None if previous.is_some() => return Err(RouteError::StalePlan),
                None => {}
            }
        }
        routes.push(OwnedRoute {
            destination: action.destination,
            scope: action.scope.clone(),
            previous,
            installed,
        });
    }

    let journal = Journal {
        schema_version: 1,
        tunnel_interface: interface.to_owned(),
        routes,
        network_service: plan.network_service.clone(),
        dns: (plan.dns_setting != DnsSetting::Static(vec![plan.dns_resolver])).then_some(
            OwnedDns {
                previous: plan.dns_setting.clone(),
                installed: DnsSetting::Static(vec![plan.dns_resolver]),
            },
        ),
    };
    write_journal(journal_path, &journal, true)?;
    for route in &journal.routes {
        let result = if route.previous.is_some() {
            backend.change_scoped(&route.destination, route.scope.as_deref(), &route.installed)
        } else {
            backend.add_scoped(&route.destination, route.scope.as_deref(), &route.installed)
        };
        if let Err(error) = result {
            let rollback = cleanup_journal(journal_path, backend);
            return match rollback {
                Ok(()) => Err(RouteError::Backend(error)),
                Err(rollback_error) => Err(rollback_error),
            };
        }
        let verified = match backend.get_scoped(&route.destination, route.scope.as_deref()) {
            Ok(verified) => verified,
            Err(error) => {
                let rollback = cleanup_journal(journal_path, backend);
                return match rollback {
                    Ok(()) => Err(RouteError::Backend(error)),
                    Err(rollback_error) => Err(rollback_error),
                };
            }
        };
        if verified.as_ref() != Some(&route.installed) {
            let rollback = cleanup_journal(journal_path, backend);
            return match rollback {
                Ok(()) => Err(RouteError::Backend(format!(
                    "installed route {} did not verify (expected {:?}, observed {:?})",
                    route.destination, route.installed, verified
                ))),
                Err(error) => Err(error),
            };
        }
    }
    if let Some(dns) = &journal.dns {
        if let Err(error) = backend.set_dns(&journal.network_service, &dns.installed) {
            let rollback = cleanup_journal(journal_path, backend);
            return match rollback {
                Ok(()) => Err(RouteError::Backend(error)),
                Err(rollback_error) => Err(rollback_error),
            };
        }
        let verified = match backend.get_dns(&journal.network_service) {
            Ok(verified) => verified,
            Err(error) => {
                let rollback = cleanup_journal(journal_path, backend);
                return match rollback {
                    Ok(()) => Err(RouteError::Backend(error)),
                    Err(rollback_error) => Err(rollback_error),
                };
            }
        };
        if verified != dns.installed {
            let rollback = cleanup_journal(journal_path, backend);
            return match rollback {
                Ok(()) => Err(RouteError::Backend(
                    "installed DNS setting did not verify".to_owned(),
                )),
                Err(error) => Err(error),
            };
        }
    }
    Ok(())
}

pub fn cleanup<B: RouteBackend>(journal_path: &Path, backend: &mut B) -> Result<(), RouteError> {
    cleanup_journal(journal_path, backend)
}

fn cleanup_journal<B: RouteBackend>(
    journal_path: &Path,
    backend: &mut B,
) -> Result<(), RouteError> {
    validate_journal_parent(journal_path)?;
    let metadata = fs::symlink_metadata(journal_path)
        .map_err(|error| RouteError::Journal(error.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(RouteError::Journal(
            "route journal must be a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(RouteError::Journal(
                "route journal ownership or permissions are unsafe".to_owned(),
            ));
        }
    }
    if metadata.len() > MAX_JOURNAL_BYTES {
        return Err(RouteError::Journal(
            "route journal exceeds size limit".to_owned(),
        ));
    }
    let bytes = fs::read(journal_path).map_err(|error| RouteError::Journal(error.to_string()))?;
    let journal: Journal =
        serde_json::from_slice(&bytes).map_err(|error| RouteError::Journal(error.to_string()))?;
    if journal.schema_version != 1
        || !valid_utun_name(&journal.tunnel_interface)
        || journal.routes.len() > MAX_JOURNAL_ROUTES
        || journal.network_service.is_empty()
        || journal.network_service.len() > MAX_JOURNAL_SERVICE_BYTES
        || journal.network_service.contains('\0')
    {
        return Err(RouteError::Journal(
            "unsupported or invalid route journal".to_owned(),
        ));
    }
    if journal.routes.iter().any(|route| {
        !valid_journal_target(route.previous.as_ref())
            || !valid_journal_target(Some(&route.installed))
            || !valid_journal_scope(route.scope.as_deref())
    }) {
        return Err(RouteError::Journal(
            "invalid route target in journal".to_owned(),
        ));
    }
    if let Some(dns) = &journal.dns {
        let current = backend
            .get_dns(&journal.network_service)
            .map_err(RouteError::Backend)?;
        if current == dns.installed {
            backend
                .set_dns(&journal.network_service, &dns.previous)
                .map_err(RouteError::Backend)?;
            if backend
                .get_dns(&journal.network_service)
                .map_err(RouteError::Backend)?
                != dns.previous
            {
                return Err(RouteError::Backend(
                    "restored DNS setting did not verify".to_owned(),
                ));
            }
        } else if current != dns.previous {
            return Err(RouteError::Conflict(format!(
                "DNS on {}",
                journal.network_service
            )));
        }
    }
    for route in journal.routes.iter().rev() {
        let current = backend
            .get_scoped(&route.destination, route.scope.as_deref())
            .map_err(RouteError::Backend)?;
        if current == route.previous {
            continue;
        }
        // A crash between deleting the owned default and inserting its replacement
        // leaves no entry. Restore only into that empty slot, never over another route.
        if current.is_none() {
            if let Some(previous) = &route.previous {
                backend
                    .add_scoped(&route.destination, route.scope.as_deref(), previous)
                    .map_err(RouteError::Backend)?;
                if backend
                    .get_scoped(&route.destination, route.scope.as_deref())
                    .map_err(RouteError::Backend)?
                    .as_ref()
                    != Some(previous)
                {
                    return Err(RouteError::Backend(
                        "restored missing route did not verify".to_owned(),
                    ));
                }
                continue;
            }
        }
        if current.as_ref() != Some(&route.installed) {
            return Err(RouteError::Conflict(route.destination.to_string()));
        }
        match &route.previous {
            Some(previous) => backend
                .change_scoped(&route.destination, route.scope.as_deref(), previous)
                .map_err(RouteError::Backend)?,
            None => backend
                .delete_scoped(&route.destination, route.scope.as_deref())
                .map_err(RouteError::Backend)?,
        }
        if backend
            .get_scoped(&route.destination, route.scope.as_deref())
            .map_err(RouteError::Backend)?
            != route.previous
        {
            return Err(RouteError::Backend(
                "restored route did not verify".to_owned(),
            ));
        }
    }
    fs::remove_file(journal_path).map_err(|error| RouteError::Journal(error.to_string()))?;
    Ok(())
}

fn matches_snapshot(plan: &RoutePlan, fresh: &Snapshot) -> bool {
    plan.physical_ipv4 == fresh.ipv4
        && plan.physical_ipv6 == fresh.ipv6
        && plan.physical_scoped_ipv4 == fresh.scoped_ipv4
        && plan.physical_scoped_ipv6 == fresh.scoped_ipv6
        && plan.network_service == fresh.network_service
        && plan.dns_setting == fresh.dns_setting
        && plan.dns_before == fresh.active_dns_servers
        && plan.preexisting_specific_routes == fresh.preexisting_specific_routes
}

fn valid_utun_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn valid_journal_target(target: Option<&RouteTarget>) -> bool {
    target.is_none_or(|target| {
        target.interface.len() <= 32
            && !target.interface.is_empty()
            && target
                .interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn valid_journal_scope(scope: Option<&str>) -> bool {
    scope.is_none_or(|scope| {
        scope.len() <= 32
            && !scope.is_empty()
            && scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn exact_scoped_route_from_netstat(
    output: &str,
    requested: &IpNet,
    scope: Option<&str>,
) -> Result<Option<RouteTarget>, String> {
    let mut matches = Vec::new();
    for line in output.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] == "Destination" || fields[0] == "Routing" {
            continue;
        }
        let interface_scoped = fields[2].contains('I');
        if scope.is_none() && interface_scoped {
            continue;
        }
        if scope.is_some_and(|scope| !interface_scoped || fields[3] != scope) {
            continue;
        }
        let Some(route) =
            parse_netstat_cidr(fields[0], fields[2], matches!(requested, IpNet::V4(_)))
        else {
            continue;
        };
        if route != *requested {
            continue;
        }
        let gateway = fields[2]
            .contains('G')
            .then(|| {
                fields[1]
                    .split_once('%')
                    .map_or(fields[1], |(address, _)| address)
                    .parse::<IpAddr>()
                    .ok()
            })
            .flatten();
        matches.push(RouteTarget {
            gateway,
            interface: fields[3].to_owned(),
        });
    }
    match matches.as_slice() {
        [] => Ok(None),
        [route] => Ok(Some(route.clone())),
        _ => Err(format!("multiple exact route entries for {requested}")),
    }
}

fn parse_netstat_cidr(destination: &str, flags: &str, ipv4_table: bool) -> Option<IpNet> {
    if destination == "default" {
        return if ipv4_table {
            "0.0.0.0/0".parse().ok()
        } else {
            "::/0".parse().ok()
        };
    }
    let (address, explicit_prefix) = match destination.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
        None => (destination, None),
    };
    let address = address
        .split_once('%')
        .map_or(address, |(address, _)| address);
    if let Ok(ip) = address.parse::<IpAddr>() {
        let prefix = explicit_prefix.unwrap_or_else(|| {
            if flags.contains('H') {
                if ip.is_ipv4() {
                    32
                } else {
                    128
                }
            } else if ip.is_ipv4() {
                24
            } else {
                64
            }
        });
        return IpNet::new(ip, prefix).ok();
    }
    let components: Vec<_> = address.split('.').collect();
    if components.iter().all(|part| part.parse::<u8>().is_ok())
        && !components.is_empty()
        && components.len() < 4
    {
        let prefix = explicit_prefix.unwrap_or((components.len() * 8) as u8);
        let mut octets = [0_u8; 4];
        for (slot, value) in octets.iter_mut().zip(components) {
            *slot = value.parse().ok()?;
        }
        return IpNet::new(IpAddr::V4(octets.into()), prefix).ok();
    }
    None
}

fn write_journal(path: &Path, journal: &Journal, exclusive: bool) -> Result<(), RouteError> {
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| RouteError::Journal("journal has no parent".to_owned()))?;
    if !parent.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(parent) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(RouteError::Journal(error.to_string())),
            }
        }
        #[cfg(not(unix))]
        fs::create_dir(parent).map_err(|error| RouteError::Journal(error.to_string()))?;
    }
    validate_journal_parent(path)?;
    let temp = path.with_extension(format!(
        "tmp.{}.{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let encoded =
        serde_json::to_vec(journal).map_err(|error| RouteError::Journal(error.to_string()))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp)
        .map_err(|error| RouteError::Journal(error.to_string()))?;
    file.write_all(&encoded)
        .and_then(|_| file.sync_all())
        .map_err(|error| {
            let _ = fs::remove_file(&temp);
            RouteError::Journal(error.to_string())
        })?;
    drop(file);
    if exclusive && path.exists() {
        let _ = fs::remove_file(&temp);
        return Err(RouteError::ExistingJournal(path.to_owned()));
    }
    let result = if exclusive {
        fs::hard_link(&temp, path)
    } else {
        fs::rename(&temp, path)
    };
    result.map_err(|error| {
        let _ = fs::remove_file(&temp);
        if exclusive && error.kind() == std::io::ErrorKind::AlreadyExists {
            RouteError::ExistingJournal(path.to_owned())
        } else {
            RouteError::Journal(error.to_string())
        }
    })?;
    if exclusive {
        fs::remove_file(&temp).map_err(|error| RouteError::Journal(error.to_string()))?;
    }
    if let Ok(directory) = fs::File::open(parent) {
        directory
            .sync_all()
            .map_err(|error| RouteError::Journal(error.to_string()))?;
    }
    Ok(())
}

fn validate_journal_parent(path: &Path) -> Result<(), RouteError> {
    let parent = path
        .parent()
        .ok_or_else(|| RouteError::Journal("journal has no parent".to_owned()))?;
    let metadata =
        fs::symlink_metadata(parent).map_err(|error| RouteError::Journal(error.to_string()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(RouteError::Journal(
            "journal directory must be a real directory".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(RouteError::Journal(
                "journal directory ownership or permissions are unsafe".to_owned(),
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub struct MacRouteBackend;

#[cfg(target_os = "macos")]
impl RouteBackend for MacRouteBackend {
    fn get(&mut self, destination: &IpNet) -> Result<Option<RouteTarget>, String> {
        self.get_scoped(destination, None)
    }

    fn get_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
    ) -> Result<Option<RouteTarget>, String> {
        let family = if matches!(destination, IpNet::V4(_)) {
            "inet"
        } else {
            "inet6"
        };
        let output = std::process::Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", family])
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "netstat failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let output = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
        exact_scoped_route_from_netstat(&output, destination, scope)
    }

    fn add(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String> {
        self.add_scoped(destination, None, target)
    }

    fn add_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
        target: &RouteTarget,
    ) -> Result<(), String> {
        let family = if matches!(destination, IpNet::V4(_)) {
            "-inet"
        } else {
            "-inet6"
        };
        let host = destination.prefix_len()
            == if matches!(destination, IpNet::V4(_)) {
                32
            } else {
                128
            };
        let dest = if host {
            destination.addr().to_string()
        } else if destination.prefix_len() == 0 {
            "default".to_owned()
        } else {
            destination.to_string()
        };
        let mut args = vec!["-n", "add", family];
        if let Some(scope) = scope {
            args.extend(["-ifscope", scope]);
        }
        if host {
            args.push("-host");
        } else if destination.prefix_len() != 0 {
            args.push("-net");
        }
        args.push(&dest);
        let gateway = target.gateway.map(|value| value.to_string());
        if let Some(gateway) = gateway.as_deref() {
            args.push(gateway);
            if !target.interface.is_empty() {
                args.extend(["-ifp", target.interface.as_str()]);
            }
        } else {
            args.extend(["-interface", target.interface.as_str()]);
        }
        run_route(&args)
    }

    fn change(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String> {
        self.change_scoped(destination, None, target)
    }

    fn change_scoped(
        &mut self,
        destination: &IpNet,
        scope: Option<&str>,
        target: &RouteTarget,
    ) -> Result<(), String> {
        // RTM_CHANGE can leave a default attached to its original interface on
        // macOS. Replace the exact global entry and restore it if insertion fails.
        let previous = self
            .get_scoped(destination, scope)?
            .ok_or("route to replace is missing")?;
        self.delete_scoped(destination, scope)?;
        if let Err(error) = self.add_scoped(destination, scope, target) {
            return match self.add_scoped(destination, scope, &previous) {
                Ok(()) => Err(error),
                Err(restore) => Err(format!(
                    "{error}; prior route restoration failed: {restore}"
                )),
            };
        }
        Ok(())
    }

    fn delete(&mut self, destination: &IpNet) -> Result<(), String> {
        self.delete_scoped(destination, None)
    }

    fn delete_scoped(&mut self, destination: &IpNet, scope: Option<&str>) -> Result<(), String> {
        let family = if matches!(destination, IpNet::V4(_)) {
            "-inet"
        } else {
            "-inet6"
        };
        let dest = if destination.prefix_len() == 0 {
            "default".to_owned()
        } else if destination.prefix_len()
            == if matches!(destination, IpNet::V4(_)) {
                32
            } else {
                128
            }
        {
            destination.addr().to_string()
        } else {
            destination.to_string()
        };
        let mut args = vec!["-n", "delete", family];
        if let Some(scope) = scope {
            args.extend(["-ifscope", scope]);
        }
        if destination.prefix_len()
            == if matches!(destination, IpNet::V4(_)) {
                32
            } else {
                128
            }
        {
            args.push("-host");
        }
        args.push(&dest);
        run_route(&args)
    }

    fn get_dns(&mut self, service: &str) -> Result<DnsSetting, String> {
        let output = std::process::Command::new("/usr/sbin/networksetup")
            .args(["-getdnsservers", service])
            .output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
        let text = String::from_utf8(output.stdout).map_err(|error| error.to_string())?;
        crate::parse_networksetup_dns(&text, service).map_err(|error| error.to_string())
    }

    fn set_dns(&mut self, service: &str, setting: &DnsSetting) -> Result<(), String> {
        let mut command = std::process::Command::new("/usr/sbin/networksetup");
        command.arg("-setdnsservers").arg(service);
        match setting {
            DnsSetting::Dynamic => {
                command.arg("Empty");
            }
            DnsSetting::Static(addresses) if !addresses.is_empty() => {
                for address in addresses {
                    command.arg(address.to_string());
                }
            }
            DnsSetting::Static(_) => {
                return Err("refusing to set an empty static resolver list".to_owned())
            }
        }
        let output = command.output().map_err(|error| error.to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
        }
    }
}

#[cfg(target_os = "macos")]
fn run_route(args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new("/sbin/route")
        .args(args)
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, DnsSetting, PhysicalRoute, RoutePlan};
    use std::{collections::HashMap, net::SocketAddr};

    struct FakeRoutes(
        HashMap<IpNet, RouteTarget>,
        DnsSetting,
        HashMap<(IpNet, String), RouteTarget>,
    );

    impl RouteBackend for FakeRoutes {
        fn get(&mut self, destination: &IpNet) -> Result<Option<RouteTarget>, String> {
            Ok(self.0.get(destination).cloned())
        }
        fn add(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String> {
            if self.0.insert(*destination, target.clone()).is_some() {
                return Err("exists".into());
            }
            Ok(())
        }
        fn change(&mut self, destination: &IpNet, target: &RouteTarget) -> Result<(), String> {
            if !self.0.contains_key(destination) {
                return Err("missing".into());
            }
            self.0.insert(*destination, target.clone());
            Ok(())
        }
        fn delete(&mut self, destination: &IpNet) -> Result<(), String> {
            self.0.remove(destination);
            Ok(())
        }

        fn get_scoped(
            &mut self,
            destination: &IpNet,
            scope: Option<&str>,
        ) -> Result<Option<RouteTarget>, String> {
            match scope {
                None => self.get(destination),
                Some(scope) => Ok(self.2.get(&(*destination, scope.to_owned())).cloned()),
            }
        }

        fn add_scoped(
            &mut self,
            destination: &IpNet,
            scope: Option<&str>,
            target: &RouteTarget,
        ) -> Result<(), String> {
            match scope {
                None => self.add(destination, target),
                Some(scope) => {
                    if self
                        .2
                        .insert((*destination, scope.to_owned()), target.clone())
                        .is_some()
                    {
                        return Err("exists".into());
                    }
                    Ok(())
                }
            }
        }

        fn change_scoped(
            &mut self,
            destination: &IpNet,
            scope: Option<&str>,
            target: &RouteTarget,
        ) -> Result<(), String> {
            match scope {
                None => self.change(destination, target),
                Some(scope) => {
                    let key = (*destination, scope.to_owned());
                    if !self.2.contains_key(&key) {
                        return Err("missing".into());
                    }
                    self.2.insert(key, target.clone());
                    Ok(())
                }
            }
        }

        fn delete_scoped(
            &mut self,
            destination: &IpNet,
            scope: Option<&str>,
        ) -> Result<(), String> {
            match scope {
                None => self.delete(destination),
                Some(scope) => {
                    self.2.remove(&(*destination, scope.to_owned()));
                    Ok(())
                }
            }
        }

        fn get_dns(&mut self, _service: &str) -> Result<DnsSetting, String> {
            Ok(self.1.clone())
        }

        fn set_dns(&mut self, _service: &str, setting: &DnsSetting) -> Result<(), String> {
            self.1 = setting.clone();
            Ok(())
        }
    }

    fn setup() -> (RoutePlan, Snapshot, FakeRoutes) {
        let snapshot = Snapshot {
            ipv4: PhysicalRoute {
                gateway: "192.0.2.1".parse().unwrap(),
                interface: "en0".into(),
            },
            ipv6: Some(PhysicalRoute {
                gateway: "fe80::1".parse().unwrap(),
                interface: "en0".into(),
            }),
            scoped_ipv4: None,
            scoped_ipv6: None,
            network_service: "Wi-Fi".into(),
            dns_setting: DnsSetting::Dynamic,
            active_dns_servers: vec!["192.0.2.53".parse().unwrap()],
            preexisting_specific_routes: vec!["IPv4 192.168.0.0/16 link#4 UCS en0".into()],
        };
        let config = Config {
            socks_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            dns_resolver: "1.1.1.1".parse().unwrap(),
            ingress_peers: vec!["198.51.100.67".parse().unwrap()],
            direct_routes: Vec::new(),
            virtual_dns: false,
            ipv6_enabled: true,
            mtu: 1400,
        };
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        let mut routes = FakeRoutes(HashMap::new(), snapshot.dns_setting.clone(), HashMap::new());
        routes.0.insert(
            "0.0.0.0/0".parse().unwrap(),
            RouteTarget {
                gateway: Some("192.0.2.1".parse().unwrap()),
                interface: "en0".into(),
            },
        );
        routes.0.insert(
            "::/0".parse().unwrap(),
            RouteTarget {
                gateway: Some("fe80::1".parse().unwrap()),
                interface: "en0".into(),
            },
        );
        (plan, snapshot, routes)
    }

    fn test_config() -> Config {
        Config {
            socks_addr: SocketAddr::from(([127, 0, 0, 1], 1080)),
            dns_resolver: "1.1.1.1".parse().unwrap(),
            ingress_peers: vec!["198.51.100.67".parse().unwrap()],
            direct_routes: Vec::new(),
            virtual_dns: false,
            ipv6_enabled: true,
            mtu: 1400,
        }
    }

    fn private_journal_dir(parent: &Path) -> PathBuf {
        let directory = parent.join("rays-macos-vpn-private");
        fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    #[test]
    fn point_to_point_interface_default_has_no_gateway_even_with_numeric_peer() {
        let table = "default fd00:7261:7973::1 USc utun7\n";
        let target = exact_scoped_route_from_netstat(table, &"::/0".parse().unwrap(), None)
            .unwrap()
            .unwrap();
        assert_eq!(target.gateway, None);
        assert_eq!(target.interface, "utun7");
    }

    #[test]
    fn global_route_lookup_preserves_scoped_defaults_from_other_adapters() {
        let v4 = "default 192.0.2.1 UGScg en0\ndefault link#25 UCSIg bridge100\n";
        assert_eq!(
            exact_scoped_route_from_netstat(v4, &"0.0.0.0/0".parse().unwrap(), None)
                .unwrap()
                .unwrap()
                .interface,
            "en0"
        );
        let v6 = "default fe80::%utun0 UGcIg utun0\ndefault fe80::%utun1 UGcIg utun1\n";
        assert_eq!(
            exact_scoped_route_from_netstat(v6, &"::/0".parse().unwrap(), None).unwrap(),
            None
        );
    }

    #[test]
    fn scoped_lookup_matches_exact_interface_and_does_not_confuse_global_default() {
        let table = "default 192.0.2.1 UGScg en0\ndefault 192.0.2.9 UGScIg en0\ndefault 192.0.2.3 UGScIg en1\n";
        let destination: IpNet = "0.0.0.0/0".parse().unwrap();
        let scoped = exact_scoped_route_from_netstat(table, &destination, Some("en0"))
            .unwrap()
            .unwrap();
        assert_eq!(scoped.interface, "en0");
        assert_eq!(scoped.gateway, Some("192.0.2.9".parse().unwrap()));
        assert_eq!(
            exact_scoped_route_from_netstat(table, &destination, Some("en2")).unwrap(),
            None
        );
    }

    #[test]
    fn apply_journals_before_routes_and_cleanup_restores_only_owned_routes() {
        let (plan, snapshot, mut routes) = setup();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        assert!(journal.exists());
        assert_eq!(
            routes.1,
            DnsSetting::Static(vec!["1.1.1.1".parse().unwrap()])
        );
        assert_eq!(
            routes
                .0
                .get(&"0.0.0.0/0".parse().unwrap())
                .unwrap()
                .interface,
            "utun7"
        );
        cleanup(&journal, &mut routes).unwrap();
        assert!(!journal.exists());
        assert_eq!(routes.1, DnsSetting::Dynamic);
        assert_eq!(
            routes
                .0
                .get(&"0.0.0.0/0".parse().unwrap())
                .unwrap()
                .interface,
            "en0"
        );
        assert!(!routes.0.contains_key(&"198.51.100.67/32".parse().unwrap()));
    }

    #[test]
    fn direct_routes_are_owned_and_restored_with_their_physical_gateway() {
        let (_base_plan, snapshot, mut routes) = setup();
        let mut config = test_config();
        config.direct_routes = vec!["203.0.113.0/24".parse().unwrap()];
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        let direct: IpNet = "203.0.113.0/24".parse().unwrap();
        assert_eq!(
            routes.0.get(&direct).unwrap().gateway,
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(routes.0.get(&direct).unwrap().interface, "en0");
        cleanup(&journal, &mut routes).unwrap();
        assert!(!routes.0.contains_key(&direct));
    }

    #[test]
    fn virtual_dns_owns_interface_scoped_physical_defaults_and_restores_them() {
        let (_base_plan, snapshot, mut routes) = setup();
        let mut config = test_config();
        config.virtual_dns = true;
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        assert_eq!(
            plan.bypass_routes
                .iter()
                .filter(|route| route.scope.is_some())
                .count(),
            2
        );
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");

        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();

        let v4: IpNet = "0.0.0.0/0".parse().unwrap();
        let v6: IpNet = "::/0".parse().unwrap();
        assert_eq!(routes.0.get(&v4).unwrap().interface, "utun7");
        assert_eq!(routes.2.get(&(v4, "en0".into())).unwrap().interface, "en0");
        assert_eq!(routes.2.get(&(v6, "en0".into())).unwrap().interface, "en0");

        cleanup(&journal, &mut routes).unwrap();
        assert!(!routes.2.contains_key(&(v4, "en0".into())));
        assert!(!routes.2.contains_key(&(v6, "en0".into())));
        assert_eq!(routes.0.get(&v4).unwrap().interface, "en0");
        assert_eq!(routes.0.get(&v6).unwrap().interface, "en0");
    }

    #[test]
    fn unrelated_scoped_default_conflicts_are_left_untouched() {
        let (_base_plan, snapshot, mut routes) = setup();
        let mut config = test_config();
        config.virtual_dns = true;
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        let v4: IpNet = "0.0.0.0/0".parse().unwrap();
        let unrelated = RouteTarget {
            gateway: Some("192.0.2.99".parse().unwrap()),
            interface: "en1".into(),
        };
        routes.2.insert((v4, "en0".into()), unrelated.clone());
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");

        assert!(matches!(
            apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes),
            Err(RouteError::StalePlan)
        ));
        assert_eq!(routes.2.get(&(v4, "en0".into())), Some(&unrelated));
        assert!(!journal.exists());
    }

    #[test]
    fn preexisting_conflicting_direct_route_is_left_untouched() {
        let (_base_plan, snapshot, mut routes) = setup();
        let destination: IpNet = "203.0.113.0/24".parse().unwrap();
        let unrelated = RouteTarget {
            gateway: Some("192.0.2.77".parse().unwrap()),
            interface: "en1".into(),
        };
        routes.0.insert(destination, unrelated.clone());
        let mut config = test_config();
        config.direct_routes = vec![destination];
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        assert!(matches!(
            apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes),
            Err(RouteError::Conflict(_))
        ));
        assert_eq!(routes.0.get(&destination), Some(&unrelated));
        assert!(!journal.exists());
    }

    #[test]
    fn already_connected_physical_direct_route_is_left_unowned() {
        let (_base_plan, snapshot, mut routes) = setup();
        let destination: IpNet = "192.168.0.0/16".parse().unwrap();
        let connected = RouteTarget {
            gateway: None,
            interface: "en0".into(),
        };
        routes.0.insert(destination, connected.clone());
        let mut config = test_config();
        config.direct_routes = vec![destination];
        let plan = RoutePlan::create(&config, &snapshot).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        assert_eq!(routes.0.get(&destination), Some(&connected));
        cleanup(&journal, &mut routes).unwrap();
        assert_eq!(routes.0.get(&destination), Some(&connected));
    }

    #[test]
    fn cleanup_restores_default_after_interrupted_replacement() {
        let (plan, snapshot, mut routes) = setup();
        let original = routes.0.clone();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        routes.0.remove(&"0.0.0.0/0".parse().unwrap());
        cleanup(&journal, &mut routes).unwrap();
        assert_eq!(routes.0, original);
        assert_eq!(routes.1, DnsSetting::Dynamic);
        assert!(!journal.exists());
    }

    #[test]
    fn missing_physical_ipv6_default_is_owned_as_absent_and_removed_on_cleanup() {
        let (mut plan, mut snapshot, mut routes) = setup();
        snapshot.ipv6 = None;
        plan.physical_ipv6 = None;
        routes.0.remove(&"::/0".parse().unwrap());
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        assert_eq!(
            routes.0.get(&"::/0".parse().unwrap()).unwrap().interface,
            "utun7"
        );
        cleanup(&journal, &mut routes).unwrap();
        assert!(!routes.0.contains_key(&"::/0".parse().unwrap()));
    }

    #[test]
    fn stale_snapshot_and_external_route_changes_are_never_overwritten_or_deleted() {
        let (plan, mut snapshot, mut routes) = setup();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        snapshot.network_service = "Ethernet".into();
        assert!(matches!(
            apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes),
            Err(RouteError::StalePlan)
        ));
        assert!(
            routes
                .0
                .get(&"0.0.0.0/0".parse().unwrap())
                .unwrap()
                .interface
                == "en0"
        );

        let (plan, snapshot, mut routes) = setup();
        apply_plan(&plan, "utun7", &snapshot, &journal, &mut routes).unwrap();
        routes.0.insert(
            "0.0.0.0/0".parse().unwrap(),
            RouteTarget {
                gateway: Some("192.0.2.254".parse().unwrap()),
                interface: "en0".into(),
            },
        );
        assert!(matches!(
            cleanup(&journal, &mut routes),
            Err(RouteError::Conflict(_))
        ));
        assert_eq!(
            routes.0.get(&"0.0.0.0/0".parse().unwrap()).unwrap().gateway,
            Some("192.0.2.254".parse().unwrap())
        );
        assert!(journal.exists());
    }

    #[test]
    fn route_table_lookup_requires_an_exact_entry_not_a_default_or_connected_fallback() {
        let table = "Routing tables\nInternet:\nDestination Gateway Flags Netif\ndefault 192.0.2.1 UGScg en0\n203.0.113/24 link#4 UCS en1\n198.51.100.67 192.0.2.1 UGHW en0\n";
        assert_eq!(
            exact_scoped_route_from_netstat(table, &"198.51.100.67/32".parse().unwrap(), None)
                .unwrap()
                .unwrap()
                .interface,
            "en0"
        );
        assert_eq!(
            exact_scoped_route_from_netstat(table, &"198.51.100.68/32".parse().unwrap(), None)
                .unwrap(),
            None
        );
        assert_eq!(
            exact_scoped_route_from_netstat(table, &"0.0.0.0/0".parse().unwrap(), None)
                .unwrap()
                .unwrap()
                .gateway,
            Some("192.0.2.1".parse().unwrap())
        );
    }

    #[test]
    fn recovery_rejects_oversized_journal_before_reading_or_parsing() {
        let (_plan, _snapshot, mut routes) = setup();
        let temp = tempfile::tempdir().unwrap();
        let journal = private_journal_dir(temp.path()).join("state.json");
        fs::write(&journal, vec![b' '; MAX_JOURNAL_BYTES as usize + 1]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            cleanup(&journal, &mut routes),
            Err(RouteError::Journal(message)) if message.contains("size limit")
        ));
    }
}
