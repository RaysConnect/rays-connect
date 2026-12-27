//! Reusable, bounded enrollment client for trusted control-plane origins.
use crate::{
    carrier, crypto,
    profile::{Endpoint, PolicySource, Profile, Transport},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{redirect::Policy, StatusCode};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, time::Duration};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

const MAX_ENROLLMENT_RESPONSE: usize = 16 * 1024;
const MAX_SERVER_INFO_RESPONSE: usize = 4 * 1024;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum EnrollmentError {
    #[error("invalid enrollment configuration")]
    InvalidConfig,
    #[error("enrollment request failed")]
    Request,
    #[error("control server denied enrollment (HTTP {0})")]
    Denied(u16),
    #[error("enrollment response too large")]
    TooLarge,
    #[error("invalid enrollment response")]
    InvalidResponse,
}

/// Input for device enrollment. Intentionally does not implement `Debug` because it holds the
/// one-time enrollment credential. A valid call consumes a one-time token at the control plane.
pub struct EnrollmentConfig {
    pub control_base: String,
    pub one_time_token: String,
    pub server_public_key: String,
    pub policy_public_key: Option<String>,
    pub name: String,
}

#[derive(Serialize)]
struct EnrollBody<'a> {
    token: &'a str,
    public_key: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerInfo {
    version: u32,
    server_public_key: String,
    policy_public_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollResponse {
    device_id: String,
    tunnel_token: String,
    policy_version: u64,
}

/// Enroll a freshly generated local device key and return a validated, ready-to-save profile.
///
/// The control origin, one-time token, Noise key and optional policy pin are validated before the
/// one-time token is sent. The server's advertised pins are fetched and checked first. Only HTTPS is accepted except for HTTP loopback test/development
/// fixtures. Redirects and environment proxies are disabled, network time is bounded, and the
/// response is size-limited before JSON deserialization.
pub async fn enroll(config: EnrollmentConfig) -> Result<Profile, EnrollmentError> {
    let EnrollmentConfig {
        control_base: base,
        one_time_token,
        server_public_key,
        policy_public_key,
        name,
    } = config;
    let token = Zeroizing::new(one_time_token);
    let control_base = validate_control_base(&base)?;
    validate_token(token.as_str())?;
    let server_key = decode_noise_key(&server_public_key)?;
    let policy_key = policy_public_key
        .as_deref()
        .map(validate_policy_key)
        .transpose()?;
    if name.trim().is_empty() || name.len() > 128 {
        return Err(EnrollmentError::InvalidConfig);
    }

    // Validate every deterministic profile field before disclosing the enrollment token.
    let placeholder = Profile {
        secret: false,
        version: 1,
        name: name.clone(),
        server_public_key: server_key.clone(),
        device_private_key: "00".repeat(32),
        tunnel_token: "x".repeat(43),
        endpoints: endpoints(&control_base).map_err(|_| EnrollmentError::InvalidConfig)?,
        manual_endpoint: None,
        policy: policy_key
            .as_ref()
            .map(|key| PolicySource::new(format!("{control_base}/api/v1/policy"), key.clone(), 1)),
    };
    placeholder
        .validate()
        .map_err(|_| EnrollmentError::InvalidConfig)?;
    let client = crate::ingress_dns::http(reqwest::Client::builder())
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| EnrollmentError::Request)?;
    let info_response = client
        .get(format!("{control_base}/api/v1/server-info"))
        .send()
        .await
        .map_err(|_| EnrollmentError::Request)?;
    if !info_response.status().is_success() {
        return Err(EnrollmentError::Denied(info_response.status().as_u16()));
    }
    let info_bytes = read_bounded_with_limit(info_response, MAX_SERVER_INFO_RESPONSE).await?;
    let server_info: ServerInfo =
        serde_json::from_slice(&info_bytes).map_err(|_| EnrollmentError::InvalidResponse)?;
    if server_info.version != 1
        || decode_noise_key(&server_info.server_public_key)? != server_key
        || policy_key
            .as_ref()
            .is_some_and(|expected| server_info.policy_public_key.as_ref() != Some(expected))
    {
        return Err(EnrollmentError::InvalidConfig);
    }

    let (private_key, device_public_key) =
        crypto::keypair().map_err(|_| EnrollmentError::Request)?;
    // Keep the generated secret guarded while any request/response failure remains possible.
    let mut private_key = Zeroizing::new(private_key);
    let response = client
        .post(format!("{control_base}/api/v1/enroll"))
        .json(&EnrollBody {
            token: token.as_str(),
            public_key: &device_public_key,
        })
        .send()
        .await
        .map_err(|_| EnrollmentError::Request)?;
    if response.status() != StatusCode::CREATED {
        return Err(EnrollmentError::Denied(response.status().as_u16()));
    }
    let bytes = read_bounded(response).await?;
    let enrolled: EnrollResponse =
        serde_json::from_slice(&bytes).map_err(|_| EnrollmentError::InvalidResponse)?;
    if enrolled.device_id.is_empty()
        || enrolled.device_id.len() > 64
        || enrolled.device_id.chars().any(char::is_control)
        || !(32..=256).contains(&enrolled.tunnel_token.len())
        || !enrolled.tunnel_token.bytes().all(|b| b.is_ascii_graphic())
        || (policy_key.is_some() && enrolled.policy_version == 0)
    {
        return Err(EnrollmentError::InvalidResponse);
    }
    let profile = Profile {
        secret: false,
        version: 1,
        name,
        server_public_key: server_key,
        device_private_key: std::mem::take(&mut *private_key),
        tunnel_token: enrolled.tunnel_token,
        endpoints: endpoints(&control_base).map_err(|_| EnrollmentError::InvalidConfig)?,
        manual_endpoint: None,
        policy: policy_key.map(|key| {
            PolicySource::new(
                format!("{control_base}/api/v1/policy"),
                key,
                enrolled.policy_version,
            )
        }),
    };
    profile
        .validate()
        .map_err(|_| EnrollmentError::InvalidResponse)?;
    // Discover signed backup origins before exporting the profile. If discovery is
    // temporarily unavailable, retain the enrolled credential: the one-time token
    // has already been consumed and retrying enrollment would lose that device.
    Ok(profile.refresh_policy().await.unwrap_or(profile))
}

fn validate_control_base(value: &str) -> Result<String, EnrollmentError> {
    if value.is_empty()
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(EnrollmentError::InvalidConfig);
    }
    let url = Url::parse(value).map_err(|_| EnrollmentError::InvalidConfig)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
        || url.port() == Some(0)
    {
        return Err(EnrollmentError::InvalidConfig);
    }
    let host = url.host_str().ok_or(EnrollmentError::InvalidConfig)?;
    let ip = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    let loopback =
        host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|address| address.is_loopback());
    match url.scheme() {
        "https" if ip.is_none() || loopback => {}
        "http" if loopback => {}
        _ => return Err(EnrollmentError::InvalidConfig),
    }
    Ok(url
        .origin()
        .ascii_serialization()
        .trim_end_matches('/')
        .to_owned())
}

fn validate_token(token: &str) -> Result<(), EnrollmentError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(token.as_bytes())
        .map_err(|_| EnrollmentError::InvalidConfig)?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(decoded) != token {
        return Err(EnrollmentError::InvalidConfig);
    }
    Ok(())
}

fn decode_noise_key(key: &str) -> Result<String, EnrollmentError> {
    let decoded = hex::decode(key).map_err(|_| EnrollmentError::InvalidConfig)?;
    if decoded.len() != 32 || decoded.iter().all(|byte| *byte == 0) {
        return Err(EnrollmentError::InvalidConfig);
    }
    Ok(hex::encode(decoded))
}

fn validate_policy_key(key: &str) -> Result<String, EnrollmentError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(key.as_bytes())
        .map_err(|_| EnrollmentError::InvalidConfig)?;
    if decoded.len() != 32
        || decoded.iter().all(|byte| *byte == 0)
        || URL_SAFE_NO_PAD.encode(&decoded) != key
    {
        return Err(EnrollmentError::InvalidConfig);
    }
    Ok(key.to_owned())
}

fn endpoints(base: &str) -> Result<Vec<Endpoint>, EnrollmentError> {
    let ws = carrier::websocket_url(base).map_err(|_| EnrollmentError::InvalidConfig)?;
    Ok(vec![
        Endpoint {
            id: "websocket".into(),
            url: ws,
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        },
        Endpoint {
            id: "https_polling".into(),
            url: format!("{base}/transport/v1/poll"),
            transport: Transport::HttpsPolling,
            certificate_der: None,
            ingress_token: None,
        },
    ])
}

async fn read_bounded(response: reqwest::Response) -> Result<Vec<u8>, EnrollmentError> {
    read_bounded_with_limit(response, MAX_ENROLLMENT_RESPONSE).await
}

async fn read_bounded_with_limit(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, EnrollmentError> {
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(EnrollmentError::TooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| EnrollmentError::Request)?
    {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(EnrollmentError::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State, http::StatusCode as AxumStatus, response::IntoResponse, routing::post,
        Json, Router,
    };
    use serde_json::{json, Value};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::{net::TcpListener, task::JoinHandle};

    struct Fixture {
        address: std::net::SocketAddr,
        requests: Arc<AtomicUsize>,
        captured_public_key: Arc<std::sync::Mutex<Option<String>>>,
        task: JoinHandle<()>,
    }
    type FixtureState = (
        Arc<AtomicUsize>,
        Value,
        AxumStatus,
        Option<String>,
        Arc<std::sync::Mutex<Option<String>>>,
    );

    async fn fixture(response: Value, status: AxumStatus, redirect: Option<String>) -> Fixture {
        let requests = Arc::new(AtomicUsize::new(0));
        let captured_public_key = Arc::new(std::sync::Mutex::new(None));
        async fn server_info(State(state): State<FixtureState>) -> Json<Value> {
            state.0.fetch_add(1, Ordering::SeqCst);
            Json(json!({
                "version": 1,
                "server_public_key": "11".repeat(32),
                "policy_public_key": URL_SAFE_NO_PAD.encode([0x23; 32]),
            }))
        }
        async fn enroll_handler(
            State((requests, response, status, redirect, captured)): State<FixtureState>,
            Json(body): Json<Value>,
        ) -> axum::response::Response {
            requests.fetch_add(1, Ordering::SeqCst);
            *captured.lock().unwrap() = body["public_key"].as_str().map(str::to_owned);
            if let Some(location) = redirect {
                return (status, [(axum::http::header::LOCATION, location)]).into_response();
            }
            (status, Json(response)).into_response()
        }
        let app = Router::new()
            .route("/api/v1/server-info", axum::routing::get(server_info))
            .route("/api/v1/enroll", post(enroll_handler))
            .with_state((
                requests.clone(),
                response,
                status,
                redirect,
                captured_public_key.clone(),
            ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Fixture {
            address,
            requests,
            captured_public_key,
            task,
        }
    }

    fn config(base: String) -> EnrollmentConfig {
        EnrollmentConfig {
            control_base: base,
            one_time_token: URL_SAFE_NO_PAD.encode([0x42; 32]),
            server_public_key: "11".repeat(32),
            policy_public_key: Some(URL_SAFE_NO_PAD.encode([0x23; 32])),
            name: "Test device".into(),
        }
    }

    fn response() -> Value {
        json!({"device_id":"device-test-id","tunnel_token":URL_SAFE_NO_PAD.encode([0x64;32]),"policy_version":7})
    }

    #[tokio::test]
    async fn enrollment_creates_bound_profile_with_pinned_origins() {
        let fixture = fixture(response(), AxumStatus::CREATED, None).await;
        let profile = enroll(config(format!("http://{}", fixture.address)))
            .await
            .unwrap();
        assert_eq!(fixture.requests.load(Ordering::SeqCst), 2);
        assert_eq!(profile.server_public_key, "11".repeat(32));
        assert_eq!(profile.policy.as_ref().unwrap().minimum_version, 7);
        let private_key = hex::decode(&profile.device_private_key).unwrap();
        assert_eq!(private_key.len(), 32);
        assert_eq!(
            fixture.captured_public_key.lock().unwrap().as_deref(),
            Some(crypto::public_key(&private_key).unwrap().as_str())
        );
        assert_eq!(profile.endpoints.len(), 2);
        assert!(profile
            .endpoints
            .iter()
            .any(|endpoint| endpoint.url.starts_with("ws://")));
        assert!(profile
            .policy
            .as_ref()
            .unwrap()
            .url
            .ends_with("/api/v1/policy"));
        assert_eq!(
            profile.policy.as_ref().unwrap().public_key,
            URL_SAFE_NO_PAD.encode([0x23; 32])
        );
        profile.validate().unwrap();
        fixture.task.abort();
    }

    #[tokio::test]
    async fn invalid_pins_and_origins_fail_before_disclosing_enrollment_token() {
        let fixture = fixture(response(), AxumStatus::CREATED, None).await;
        let mut invalid = config(format!("http://{}", fixture.address));
        invalid.server_public_key = "nope".into();
        assert_eq!(
            enroll(invalid).await.err().unwrap(),
            EnrollmentError::InvalidConfig
        );
        let mut invalid = config(format!("http://{}", fixture.address));
        invalid.policy_public_key = Some("not-a-key".into());
        assert_eq!(
            enroll(invalid).await.err().unwrap(),
            EnrollmentError::InvalidConfig
        );
        let mut invalid = config(format!("http://{}", fixture.address));
        invalid.control_base.push_str("?token=leak");
        assert_eq!(
            enroll(invalid).await.err().unwrap(),
            EnrollmentError::InvalidConfig
        );
        assert_eq!(fixture.requests.load(Ordering::SeqCst), 0);
        fixture.task.abort();
    }

    #[tokio::test]
    async fn mismatched_server_pins_are_rejected_before_the_one_time_token_is_sent() {
        let noise_fixture = fixture(response(), AxumStatus::CREATED, None).await;
        let mut cfg = config(format!("http://{}", noise_fixture.address));
        cfg.server_public_key = "22".repeat(32);
        assert_eq!(
            enroll(cfg).await.err().unwrap(),
            EnrollmentError::InvalidConfig
        );
        assert_eq!(noise_fixture.requests.load(Ordering::SeqCst), 1);
        noise_fixture.task.abort();

        let policy_fixture = fixture(response(), AxumStatus::CREATED, None).await;
        let mut cfg = config(format!("http://{}", policy_fixture.address));
        cfg.policy_public_key = Some(URL_SAFE_NO_PAD.encode([0x24; 32]));
        assert_eq!(
            enroll(cfg).await.err().unwrap(),
            EnrollmentError::InvalidConfig
        );
        assert_eq!(policy_fixture.requests.load(Ordering::SeqCst), 1);
        policy_fixture.task.abort();
    }

    #[tokio::test]
    async fn redirects_are_not_followed_and_denials_do_not_expose_body() {
        let target_hits = Arc::new(AtomicUsize::new(0));
        let hits = target_hits.clone();
        async fn target(State(hits): State<Arc<AtomicUsize>>) -> AxumStatus {
            hits.fetch_add(1, Ordering::SeqCst);
            AxumStatus::OK
        }
        let target_app = Router::new()
            .route("/target", post(target))
            .with_state(hits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_address = listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let _ = axum::serve(listener, target_app).await;
        });
        let denied = fixture(
            json!({"error":"SECRET_RESPONSE_BODY"}),
            AxumStatus::TEMPORARY_REDIRECT,
            Some(format!("http://{target_address}/target")),
        )
        .await;
        let mut cfg = config(format!("http://{}", denied.address));
        let token = URL_SAFE_NO_PAD.encode([0x97; 32]);
        cfg.one_time_token = token.clone();
        let error = enroll(cfg).await.err().unwrap();
        assert_eq!(error, EnrollmentError::Denied(307));
        let display = error.to_string();
        assert!(!display.contains(&token));
        assert!(!display.contains("SECRET_RESPONSE_BODY"));
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        denied.task.abort();
        target_task.abort();
    }

    #[tokio::test]
    async fn response_size_and_malformed_body_are_rejected() {
        let oversized = fixture(
            json!({"padding":"x".repeat(MAX_ENROLLMENT_RESPONSE + 1)}),
            AxumStatus::CREATED,
            None,
        )
        .await;
        assert_eq!(
            enroll(config(format!("http://{}", oversized.address)))
                .await
                .err()
                .unwrap(),
            EnrollmentError::TooLarge
        );
        oversized.task.abort();

        let malformed = fixture(
            json!({"device_id":"broken","tunnel_token":"short","policy_version":1}),
            AxumStatus::CREATED,
            None,
        )
        .await;
        assert_eq!(
            enroll(config(format!("http://{}", malformed.address)))
                .await
                .err()
                .unwrap(),
            EnrollmentError::InvalidResponse
        );
        malformed.task.abort();

        async fn bad_json() -> (
            AxumStatus,
            [(axum::http::header::HeaderName, &'static str); 1],
            &'static str,
        ) {
            (
                AxumStatus::CREATED,
                [(axum::http::header::CONTENT_TYPE, "application/json")],
                "{not-json",
            )
        }
        let bad_app = Router::new()
            .route(
                "/api/v1/server-info",
                axum::routing::get(|| async {
                    Json(json!({
                        "version": 1,
                        "server_public_key": "11".repeat(32),
                        "policy_public_key": URL_SAFE_NO_PAD.encode([0x23; 32]),
                    }))
                }),
            )
            .route("/api/v1/enroll", post(bad_json));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let bad_task = tokio::spawn(async move {
            let _ = axum::serve(listener, bad_app).await;
        });
        assert_eq!(
            enroll(config(format!("http://{address}")))
                .await
                .err()
                .unwrap(),
            EnrollmentError::InvalidResponse
        );
        bad_task.abort();
    }

    #[tokio::test]
    async fn server_denial_is_generic_and_never_contains_body_or_token() {
        let denied = fixture(
            json!({"error":"SECRET_RESPONSE_BODY"}),
            AxumStatus::UNAUTHORIZED,
            None,
        )
        .await;
        let mut cfg = config(format!("http://{}", denied.address));
        cfg.one_time_token = URL_SAFE_NO_PAD.encode([0x42; 32]);
        let token = cfg.one_time_token.clone();
        let error = enroll(cfg).await.err().unwrap();
        assert_eq!(error, EnrollmentError::Denied(401));
        assert!(!error.to_string().contains(&token));
        assert!(!error.to_string().contains("SECRET_RESPONSE_BODY"));
        denied.task.abort();
    }
}
