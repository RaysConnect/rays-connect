use std::{
    collections::{BTreeSet, HashSet},
    future::Future,
    net::IpAddr,
    time::Duration,
};
use tokio::{task::JoinSet, time::timeout};

#[cfg(target_os = "windows")]
pub async fn check_tunnel(
    profile: &rays_network::Profile,
    rules: &rays_network::RoutingRules,
) -> Result<(), String> {
    if rules.matches_host("example.com") {
        // A bypassed website cannot be used to prove the tunnel works.
        return rays_network::client::probe_profile(profile)
            .await
            .map(|_| ())
            .map_err(|_| "The authenticated tunnel is unreachable".to_owned());
    }
    let proxy = reqwest::Proxy::all("socks5h://127.0.0.1:1080").map_err(|e| e.to_string())?;
    let response = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?
        .get("https://example.com/")
        .send()
        .await
        .map_err(|_| {
            "The encrypted tunnel is unreachable; Windows routes were not changed".to_owned()
        })?;
    if !response.status().is_success() {
        return Err("The encrypted tunnel check failed; Windows routes were not changed".into());
    }
    Ok(())
}

pub async fn resolve(hosts: HashSet<String>) -> Result<Vec<IpAddr>, String> {
    resolve_with(hosts, Duration::from_secs(10), |host| async move {
        tokio::net::lookup_host((host.as_str(), 443))
            .await
            .map(|addresses| addresses.map(|a| a.ip()).collect())
            .map_err(|e| e.to_string())
    })
    .await
}

// One shared deadline bounds DNS setup even when several ingress names
// are unavailable. Dropping the JoinSet cancels outstanding tasks.
async fn resolve_with<F, Fut>(
    hosts: HashSet<String>,
    budget: Duration,
    lookup: F,
) -> Result<Vec<IpAddr>, String>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Result<Vec<IpAddr>, String>> + Send + 'static,
{
    let mut addresses = BTreeSet::new();
    let mut names = Vec::new();
    for host in hosts {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !ip.is_loopback() {
                addresses.insert(ip);
            }
        } else {
            names.push(host);
        }
    }
    if names.len() > 32 {
        return Err("Too many ingress DNS names".into());
    }
    timeout(budget, async {
        let mut tasks = JoinSet::new();
        while !names.is_empty() || !tasks.is_empty() {
            while tasks.len() < 8 {
                let Some(host) = names.pop() else { break };
                tasks.spawn(lookup(host));
            }
            if let Some(result) = tasks.join_next().await {
                let ips = result.map_err(|_| "Ingress lookup interrupted")??;
                addresses.extend(ips.into_iter().filter(|ip| !ip.is_loopback()));
            }
        }
        if addresses.is_empty() || addresses.len() > 64 {
            return Err("Expected 1..64 ingress addresses".to_owned());
        }
        Ok(addresses.into_iter().collect())
    })
    .await
    .map_err(|_| "Ingress DNS lookup timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn eight_independent_names_can_resolve_together() {
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let hosts = (0..8).map(|i| format!("node{i}.test")).collect();
        let answer = resolve_with(hosts, Duration::from_secs(2), |_| {
            let barrier = barrier.clone();
            async move {
                barrier.wait().await;
                Ok(vec![
                    "127.0.0.1".parse().unwrap(),
                    "192.0.2.1".parse().unwrap(),
                ])
            }
        })
        .await
        .unwrap();
        assert_eq!(answer, vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn incomplete_lookups_never_install_partial_routes() {
        let hosts = HashSet::from(["192.0.2.1".into(), "missing.test".into()]);
        let result = resolve_with(hosts.clone(), Duration::from_millis(50), |_| {
            std::future::pending()
        })
        .await;
        assert_eq!(result.unwrap_err(), "Ingress DNS lookup timed out");
        let result = resolve_with(hosts, Duration::from_secs(1), |_| async {
            Err("DNS failure".into())
        })
        .await;
        assert_eq!(result.unwrap_err(), "DNS failure");
    }

    #[tokio::test]
    async fn literal_addresses_are_preserved_without_dns() {
        let ips = resolve(HashSet::from(["192.0.2.7".into(), "2001:db8::1".into()]))
            .await
            .unwrap();
        assert_eq!(ips.len(), 2);
        assert!(resolve(HashSet::from(["127.0.0.1".into()])).await.is_err());
    }
}
