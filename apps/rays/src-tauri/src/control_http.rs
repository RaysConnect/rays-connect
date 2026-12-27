//! Native control-plane transport. Credentials never follow redirects and writes
//! are sent once, after an unauthenticated health probe selects a reachable path.
use reqwest::{Client, Method};
use serde::Serialize;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tauri::State;
use tokio::sync::Mutex;
use url::Url;

#[derive(Clone)]
struct Route {
    origin: String,
    client: Client,
    until: Instant,
}
#[derive(Default)]
pub struct ControlHttpState(Mutex<HashMap<String, Route>>);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    status: u16,
    body: String,
    content_type: String,
}

fn origin(raw: &str) -> Result<String, String> {
    let u = Url::parse(raw).map_err(|_| "Invalid control origin")?;
    let local = u.host_str().is_some_and(|h| {
        h == "localhost"
            || h == "[::1]"
            || h.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    if (u.scheme() != "https" && !(u.scheme() == "http" && local))
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("Unsafe control origin".into());
    }
    Ok(u.origin().ascii_serialization())
}
fn validate_request(path: &str, method: &str, body: Option<&str>) -> Result<Method, String> {
    if !(path == "/health" || path.starts_with("/api/v1/"))
        || path.contains(['#', '\\'])
        || path.contains("..")
        || path.len() > 4096
        || body.is_some_and(|b| b.len() > 1024 * 1024)
    {
        return Err("Invalid control request".into());
    }
    match method {
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" => {
            Method::from_bytes(method.as_bytes()).map_err(|_| "Invalid method".into())
        }
        _ => Err("Invalid method".into()),
    }
}
async fn reply(mut response: reqwest::Response) -> Result<Reply, String> {
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Control response interrupted")?
    {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err("Control response too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Reply {
        status,
        body: String::from_utf8(bytes).map_err(|_| "Invalid control response")?,
        content_type,
    })
}
async fn healthy(client: &Client, base: &str) -> bool {
    let Ok(response) = client.get(format!("{base}/health")).send().await else {
        return false;
    };
    let Ok(r) = reply(response).await else {
        return false;
    };
    r.status == 200
        && ((r.content_type.starts_with("text/plain") && r.body.trim() == "ok")
            || (r.content_type.contains("application/json")
                && serde_json::from_str::<serde_json::Value>(&r.body)
                    .ok()
                    .is_some_and(|v| v["ok"] == true)))
}
async fn select(base: &str) -> Result<Route, String> {
    let u = Url::parse(base).map_err(|_| "Invalid origin")?;
    let host = u.host_str().ok_or("Missing host")?.to_owned();
    let port = u.port_or_known_default().ok_or("Missing port")?;
    let addresses = tokio::time::timeout(
        Duration::from_secs(4),
        rays_network::ingress_dns::lookup(&host, port),
    )
    .await
    .map_err(|_| "Control DNS timed out")?
    .map_err(|_| "Control DNS failed")?;
    let mut probes = tokio::task::JoinSet::new();
    for address in addresses.into_iter().take(4) {
        let builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(12))
            .pool_max_idle_per_host(0);
        let client = rays_network::ingress_dns::http(builder)
            .resolve(&host, address)
            .build()
            .map_err(|_| "Control transport unavailable")?;
        let base = base.to_owned();
        probes.spawn(async move {
            if healthy(&client, &base).await {
                Some(Route {
                    origin: base,
                    client,
                    until: Instant::now() + Duration::from_secs(45),
                })
            } else {
                None
            }
        });
    }
    while let Some(result) = probes.join_next().await {
        if let Ok(Some(route)) = result {
            probes.abort_all();
            return Ok(route);
        }
    }
    Err("No control API path is reachable".into())
}

#[tauri::command]
pub async fn control_http_request(
    base: String,
    path: String,
    method: String,
    body: Option<String>,
    token: Option<String>,
    state: State<'_, ControlHttpState>,
    clients: State<'_, super::ClientState>,
) -> Result<Reply, String> {
    let base = origin(&base)?;
    let method = validate_request(&path, &method, body.as_deref())?;
    // Serialize path selection, not requests. This avoids a probe stampede at login.
    let route = {
        let mut routes = state.0.lock().await;
        routes.retain(|_, r| r.until > Instant::now());
        if let Some(route) = routes.get(&base) {
            route.clone()
        } else {
            let mut selected = select(&base).await;
            if selected.is_err() {
                let profile = clients.inner.lock().await.profile.clone();
                if let Some(profile) = profile {
                    // Only a profile for this configured origin can authorize alternatives.
                    let belongs = profile.policy.as_ref().is_some_and(|p| {
                        std::iter::once(&p.url)
                            .chain(p.fallback_urls.iter())
                            .any(|url| origin(url).ok().as_deref() == Some(&base))
                    });
                    if belongs {
                        if let Ok(Ok(verified)) =
                            tokio::time::timeout(Duration::from_secs(35), profile.refresh_policy())
                                .await
                        {
                            if let Some(policy) = &verified.policy {
                                let origins: std::collections::BTreeSet<_> =
                                    std::iter::once(&policy.url)
                                        .chain(policy.fallback_urls.iter())
                                        .filter_map(|u| origin(u).ok())
                                        .collect();
                                if origins.contains(&base) {
                                    for alternate in
                                        origins.into_iter().filter(|u| u != &base).take(4)
                                    {
                                        selected = select(&alternate).await;
                                        if selected.is_ok() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let route = selected?;
            if routes.len() >= 8 {
                routes.clear();
            }
            routes.insert(base.clone(), route.clone());
            route
        }
    };
    let mut request = route
        .client
        .request(method, format!("{}{path}", route.origin))
        .header("Accept", "application/json");
    if path.starts_with("/api/v1/cloudflare/accounts") {
        request = request.timeout(Duration::from_secs(45));
    }
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request
            .header("Content-Type", "application/json")
            .body(body);
    }
    let result = match request.send().await {
        Ok(r) => reply(r).await,
        Err(_) => Err(
            "Control request failed; its outcome may be unknown. Refresh before retrying changes."
                .into(),
        ),
    };
    if result
        .as_ref()
        .map_or(true, |r| r.status == 429 || r.status >= 500)
    {
        state.0.lock().await.remove(&base);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_origins_and_requests() {
        for bad in [
            "http://example.com",
            "https://user:pass@example.com",
            "https://example.com?secret=x",
        ] {
            assert!(origin(bad).is_err());
        }
        assert_eq!(
            origin("https://example.com/api/v1/policy").unwrap(),
            "https://example.com"
        );
        assert!(origin("http://127.0.0.1:8765").is_ok());
        for path in [
            "//evil.test/api/v1/",
            "/api/v1/../secret",
            "/other",
            "/api/v1/x#fragment",
        ] {
            assert!(validate_request(path, "GET", None).is_err());
        }
        assert!(validate_request("/api/v1/users?limit=50", "GET", None).is_ok());
    }
    #[tokio::test]
    async fn rejects_html_health_and_does_not_follow_redirects() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for response in ["HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/health\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { let (mut stream, _) = listener.accept().await.unwrap(); let mut buf = [0; 4096]; let _ = stream.read(&mut buf).await; stream.write_all(response.as_bytes()).await.unwrap(); });
            assert_eq!(select(&base).await.is_ok(), response.contains("text/plain"));
        }
    }
}

#[cfg(test)]
mod live_probe {
    #[tokio::test]
    #[ignore = "requires explicit live control origin"]
    async fn control_health() {
        let base = std::env::var("RAYS_TEST_CONTROL_ORIGIN").unwrap();
        let route = super::select(&base)
            .await
            .expect("live native control health");
        assert!(super::healthy(&route.client, &route.origin).await);
    }
}

#[cfg(test)]
mod live_admin_probe {
    #[tokio::test]
    #[ignore = "requires explicit private admin environment file and live origin"]
    async fn login_and_read_users() {
        let base = std::env::var("RAYS_TEST_CONTROL_ORIGIN").unwrap();
        let file = std::env::var("RAYS_TEST_ADMIN_ENV").unwrap();
        let secret = std::fs::read_to_string(file).unwrap();
        let password = secret
            .lines()
            .find_map(|l| l.strip_prefix("RAYS_ADMIN_PASSWORD="))
            .unwrap()
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        let route = super::select(&base).await.unwrap();
        let login = route
            .client
            .post(format!("{}/api/v1/login", route.origin))
            .header("Content-Type", "application/json")
            .body(serde_json::json!({"password":password}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(login.status().as_u16(), 200);
        let result = super::reply(login).await.unwrap();
        let value: serde_json::Value = serde_json::from_str(&result.body).unwrap();
        let response = route
            .client
            .get(format!("{}/api/v1/users?limit=10", route.origin))
            .bearer_auth(value["token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let result = super::reply(response).await.unwrap();
        assert!(serde_json::from_str::<serde_json::Value>(&result.body).is_ok());
    }
}
