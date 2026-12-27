//! Optional stable edge bridge, provisioned by the server rather than the desktop browser.
use anyhow::{ensure, Context, Result};
use reqwest::{Client, Response, StatusCode};
use serde_json::{json, Value};
use std::time::Duration;

async fn response(mut response: Response) -> Result<Value> {
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= 1024 * 1024,
            "Worker API response too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    // Never echo provider bodies, which can contain submitted values.
    ensure!(status.is_success(), "Worker API returned HTTP {status}");
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(value["success"] == true, "Worker API rejected request");
    Ok(value["result"].clone())
}

fn script(origin: &str) -> String {
    let origin = serde_json::to_string(origin).expect("string serialization");
    format!(
        r#"export default {{ async fetch(request) {{
  const incoming = new URL(request.url);
  if (!['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'].includes(request.method)) return new Response('Method not allowed', {{status:405}});
  if (!(incoming.pathname === '/health' || incoming.pathname.startsWith('/transport/v1/') || incoming.pathname.startsWith('/api/v1/'))) return new Response('Not found', {{status:404}});
  const target = new URL({origin});
  target.pathname = incoming.pathname;
  target.search = incoming.search;
  const headers = new Headers(request.headers);
  headers.delete('cookie');
  headers.delete('host');
  const upstream = new Request(target, {{method:request.method,headers,body:['GET','HEAD'].includes(request.method)?undefined:request.body,redirect:'manual'}});
  return fetch(upstream, {{cf:{{cacheTtl:0,cacheEverything:false}}}});
}} }};
"#
    )
}

pub async fn provision(account: &str, token: &str, tunnel: &str, origin: &str) -> Result<String> {
    provision_at(
        account,
        token,
        tunnel,
        origin,
        "https://api.cloudflare.com/client/v4",
    )
    .await
}

async fn provision_at(
    account: &str,
    token: &str,
    tunnel: &str,
    origin: &str,
    base: &str,
) -> Result<String> {
    ensure!(
        account.len() == 32 && account.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid Worker account identity"
    );
    ensure!(
        tunnel.len() == 36 && tunnel.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'),
        "invalid Worker ownership identity"
    );
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let account_base = format!("{base}/accounts/{account}/workers");
    let subdomain_url = format!("{account_base}/subdomain");
    let fetched = client.get(&subdomain_url).bearer_auth(token).send().await?;
    let domain = if fetched.status() == StatusCode::NOT_FOUND {
        // Never change an existing account namespace. A lost PUT response is recovered by GET.
        response(
            client
                .put(&subdomain_url)
                .bearer_auth(token)
                .json(&json!({"subdomain":format!("rays-connect-{}", &account[..8])}))
                .send()
                .await?,
        )
        .await?
    } else {
        response(fetched).await?
    };
    let subdomain = domain["subdomain"]
        .as_str()
        .context("Worker namespace missing")?;
    ensure!(
        !subdomain.is_empty()
            && subdomain.len() <= 63
            && subdomain
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "invalid Worker namespace"
    );
    let name = format!("rays-connect-{}", &tunnel[..8]);
    let owner = format!("rays-connect-owner-{tunnel}");
    let script_url = format!("{account_base}/scripts/{name}");
    let settings = client
        .get(format!("{script_url}/settings"))
        .bearer_auth(token)
        .send()
        .await?;
    if settings.status() != StatusCode::NOT_FOUND {
        let settings = response(settings).await?;
        ensure!(
            settings["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|tag| tag == &owner)),
            "Worker name belongs to an untracked resource"
        );
    }
    let metadata = json!({"main_module":"bridge.mjs","compatibility_date":"2026-10-01","tags":[owner],"logpush":false,"observability":{"enabled":false}});
    let boundary = format!("rays-connect-{tunnel}");
    let payload = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"bridge.mjs\"; filename=\"bridge.mjs\"\r\nContent-Type: application/javascript+module\r\n\r\n{}\r\n--{boundary}--\r\n",script(origin));
    response(
        client
            .put(&script_url)
            .bearer_auth(token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(payload)
            .send()
            .await?,
    )
    .await?;
    let enabled = response(
        client
            .post(format!("{script_url}/subdomain"))
            .bearer_auth(token)
            .json(&json!({"enabled":true,"previews_enabled":false}))
            .send()
            .await?,
    )
    .await?;
    ensure!(enabled["enabled"] == true, "Worker ingress was not enabled");
    let result = format!("https://{name}.{subdomain}.workers.dev");
    eprintln!("Cloudflare Worker bridge reconciled for {result}");
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn separate_accounts_get_distinct_workers_for_the_same_owned_origin() {
        use axum::{
            extract::Path,
            routing::{get, post, put},
            Json, Router,
        };
        use std::sync::{Arc, Mutex};
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen = writes.clone();
        let app = Router::new()
            .route("/accounts/{account}/workers/subdomain", get(|Path(account): Path<String>| async move {
                Json(json!({"success":true,"result":{"subdomain":format!("owner-{}",&account[..8])}}))
            }))
            .route("/accounts/{account}/workers/scripts/{name}/settings", get(|| async { StatusCode::NOT_FOUND }))
            .route("/accounts/{account}/workers/scripts/{name}", put(move |Path((account,_)): Path<(String,String)>, body: String| {
                let seen = seen.clone();
                async move {
                    assert!(body.contains("https://owned.example.net"));
                    assert!(!body.contains("private-test-token"));
                    seen.lock().unwrap().push(account);
                    Json(json!({"success":true,"result":{}}))
                }
            }))
            .route("/accounts/{account}/workers/scripts/{name}/subdomain", post(|| async {
                Json(json!({"success":true,"result":{"enabled":true}}))
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let base = format!("http://{addr}");
        let tunnel = "12345678-1234-1234-1234-123456789abc";
        let first = provision_at(
            &"a".repeat(32),
            "private-test-token-a",
            tunnel,
            "https://owned.example.net",
            &base,
        )
        .await
        .unwrap();
        let second = provision_at(
            &"b".repeat(32),
            "private-test-token-b",
            tunnel,
            "https://owned.example.net",
            &base,
        )
        .await
        .unwrap();
        assert_eq!(
            first,
            "https://rays-connect-12345678.owner-aaaaaaaa.workers.dev"
        );
        assert_eq!(
            second,
            "https://rays-connect-12345678.owner-bbbbbbbb.workers.dev"
        );
        assert_eq!(
            writes.lock().unwrap().as_slice(),
            &["a".repeat(32), "b".repeat(32)]
        );
        server.abort();
    }

    #[tokio::test]
    async fn refuses_unowned_workers_before_uploading_or_enabling_them() {
        use axum::{
            routing::{get, put},
            Json, Router,
        };
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        let writes = Arc::new(AtomicUsize::new(0));
        let seen = writes.clone();
        let account = "a".repeat(32);
        let tunnel = "12345678-1234-1234-1234-123456789abc";
        let prefix = format!("/accounts/{account}/workers");
        let app = Router::new()
            .route(
                &format!("{prefix}/subdomain"),
                get(|| async {
                    Json(json!({"success":true,"result":{"subdomain":"existing-owner"}}))
                }),
            )
            .route(
                &format!("{prefix}/scripts/rays-connect-12345678/settings"),
                get(|| async { Json(json!({"success":true,"result":{"tags":["somebody-else"]}})) }),
            )
            .route(
                &format!("{prefix}/scripts/rays-connect-12345678"),
                put(move || {
                    let seen = seen.clone();
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"success":true,"result":{}}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let error = provision_at(
            &account,
            "private-test-token",
            tunnel,
            "https://connect.example.net",
            &format!("http://{addr}"),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("untracked"));
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        server.abort();
    }
}
