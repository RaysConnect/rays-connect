use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Response, StatusCode},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rays_network::policy::validate_policy_url;
use rays_network::policy::{verify_policy_response, ClientPolicy, PolicyCheckpoint, PolicyError};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const NOW: i64 = 1_800_000_000;

fn identity() -> [u8; 32] {
    [0x5a; 32]
}

fn valid_policy() -> ClientPolicy {
    ClientPolicy {
        direct_endpoints: Vec::new(),
        version: 7,
        issued_at: NOW - 5,
        expires_at: NOW + 295,
        endpoints: vec!["https://edge.example.com".to_owned()],
        server_identity: Some(hex::encode(identity())),
        transports: vec!["websocket".to_owned(), "native_quic".to_owned()],
    }
}

fn make_response(policy: &ClientPolicy, key: &SigningKey) -> Vec<u8> {
    let canonical = serde_json::to_vec(policy).unwrap();
    let signature = key.sign(&canonical);
    serde_json::to_vec(&json!({
        "policy":policy,
        "signature":URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        "public_key":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
    }))
    .unwrap()
}

fn verify(
    body: &[u8],
    key: &SigningKey,
    checkpoint: PolicyCheckpoint,
) -> Result<rays_network::policy::VerifiedPolicy, PolicyError> {
    verify_policy_response(
        body,
        &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        &identity(),
        1,
        checkpoint,
        NOW,
    )
}

#[test]
fn accepts_pinned_signed_policy_and_returns_monotonic_checkpoint() {
    let key = SigningKey::from_bytes(&[0x33; 32]);
    let body = make_response(&valid_policy(), &key);
    let verified = verify(&body, &key, PolicyCheckpoint::default()).unwrap();
    assert_eq!(verified.policy.version, 7);
    assert_eq!(verified.checkpoint.version, 7);
    assert_eq!(verified.checkpoint.issued_at, NOW - 5);
}

#[test]
fn rejects_wrong_pins_tampering_and_identity_mismatch() {
    let key = SigningKey::from_bytes(&[0x33; 32]);
    let other = SigningKey::from_bytes(&[0x44; 32]);
    let body = make_response(&valid_policy(), &key);
    assert_eq!(
        verify_policy_response(
            &body,
            &URL_SAFE_NO_PAD.encode(other.verifying_key().to_bytes()),
            &identity(),
            1,
            PolicyCheckpoint::default(),
            NOW,
        )
        .unwrap_err(),
        PolicyError::Signature
    );

    let mut changed: Value = serde_json::from_slice(&body).unwrap();
    changed["policy"]["endpoints"][0] = json!("https://evil.example");
    assert_eq!(
        verify(
            &serde_json::to_vec(&changed).unwrap(),
            &key,
            Default::default()
        ),
        Err(PolicyError::Signature)
    );

    assert_eq!(
        verify_policy_response(
            &body,
            &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            &[0x77; 32],
            1,
            PolicyCheckpoint::default(),
            NOW,
        )
        .unwrap_err(),
        PolicyError::Identity
    );
}

#[test]
fn rejects_replayed_versions_and_issue_times() {
    let key = SigningKey::from_bytes(&[0x33; 32]);
    let body = make_response(&valid_policy(), &key);
    assert_eq!(
        verify(
            &body,
            &key,
            PolicyCheckpoint {
                version: 8,
                issued_at: 0
            }
        )
        .unwrap_err(),
        PolicyError::Stale
    );
    assert_eq!(
        verify(
            &body,
            &key,
            PolicyCheckpoint {
                version: 7,
                issued_at: NOW
            }
        )
        .unwrap_err(),
        PolicyError::Stale
    );
    let mut higher_but_older = valid_policy();
    higher_but_older.version = 8;
    assert_eq!(
        verify(
            &make_response(&higher_but_older, &key),
            &key,
            PolicyCheckpoint {
                version: 7,
                issued_at: NOW,
            },
        )
        .unwrap_err(),
        PolicyError::Stale
    );
    assert_eq!(
        verify_policy_response(
            &body,
            &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            &identity(),
            8,
            PolicyCheckpoint::default(),
            NOW,
        )
        .unwrap_err(),
        PolicyError::Stale
    );
}

#[test]
fn rejects_expired_future_long_lived_and_unsafe_signed_policies() {
    let key = SigningKey::from_bytes(&[0x33; 32]);
    for (issued_at, expires_at) in [
        (NOW - 500, NOW - 1),
        (NOW + 31, NOW + 100),
        (NOW - 1, NOW + 600),
    ] {
        let mut policy = valid_policy();
        policy.issued_at = issued_at;
        policy.expires_at = expires_at;
        assert_eq!(
            verify(&make_response(&policy, &key), &key, Default::default()).unwrap_err(),
            PolicyError::Time
        );
    }

    for endpoint in [
        "http://203.0.113.5:80",
        "https://203.0.113.5",
        "https://[2001:db8::1]",
        "https://user@edge.example.com",
        "https://edge.example.com/path",
        "https://edge.example.com?x=1",
        "http://edge.example.com",
    ] {
        let mut policy = valid_policy();
        policy.endpoints = vec![endpoint.to_owned()];
        assert_eq!(
            verify(&make_response(&policy, &key), &key, Default::default()).unwrap_err(),
            PolicyError::Endpoint,
            "{endpoint}"
        );
    }

    for endpoint in [
        "http://127.0.0.1:8765",
        "http://[::1]:8765",
        "https://127.0.0.1:8765",
        "https://[::1]:8765",
        "https://localhost:8765",
    ] {
        let mut policy = valid_policy();
        policy.endpoints = vec![endpoint.to_owned()];
        assert!(
            verify(&make_response(&policy, &key), &key, Default::default()).is_ok(),
            "{endpoint}"
        );
    }

    let mut unsupported = valid_policy();
    unsupported.transports = vec!["wireguard".to_owned()];
    assert_eq!(
        verify(&make_response(&unsupported, &key), &key, Default::default()).unwrap_err(),
        PolicyError::Transport
    );
}

#[test]
fn policy_url_validation_blocks_query_credentials_and_public_plaintext() {
    for url in [
        "https://control.example/api/v1/policy?token=secret",
        "https://user@control.example/api/v1/policy",
        "http://control.example/api/v1/policy",
        "http://203.0.113.5/api/v1/policy",
        "https://[2001:db8::1]/api/v1/policy",
    ] {
        assert_eq!(
            validate_policy_url(url),
            Err(PolicyError::Endpoint),
            "{url}"
        );
    }
    for url in [
        "https://control.example/api/v1/policy",
        "http://127.0.0.1:8080/api/v1/policy",
        "https://[::1]:8443/api/v1/policy",
    ] {
        assert_eq!(validate_policy_url(url), Ok(()), "{url}");
    }
}

#[test]
fn rejects_oversized_and_unknown_schema_fields() {
    let key = SigningKey::from_bytes(&[0x33; 32]);
    let huge = vec![b' '; 64 * 1024 + 1];
    assert_eq!(
        verify(&huge, &key, Default::default()).unwrap_err(),
        PolicyError::TooLarge
    );

    let body = make_response(&valid_policy(), &key);
    let mut changed: Value = serde_json::from_slice(&body).unwrap();
    changed["policy"]["unrecognized"] = json!(true);
    assert_eq!(
        verify(
            &serde_json::to_vec(&changed).unwrap(),
            &key,
            Default::default()
        )
        .unwrap_err(),
        PolicyError::Invalid
    );
}

#[tokio::test]
async fn fetch_uses_bearer_and_rejects_redirects_and_oversized_wire_bodies() {
    #[derive(Clone)]
    struct Mock(Vec<u8>, Arc<Mutex<bool>>);

    async fn handler(State(mock): State<Mock>, headers: HeaderMap) -> Response<Body> {
        let authorized = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            == Some("Bearer device-token");
        *mock.1.lock().unwrap() = authorized;
        Response::new(Body::from(mock.0))
    }

    async fn start(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{address}"), task)
    }

    let key = SigningKey::from_bytes(&[0x33; 32]);
    let auth_seen = Arc::new(Mutex::new(false));
    let app = Router::new()
        .route("/policy", get(handler))
        .with_state(Mock(
            make_response(&valid_policy(), &key),
            auth_seen.clone(),
        ));
    let (base, task) = start(app).await;
    let verified = rays_network::policy::fetch_policy(
        &format!("{base}/policy"),
        "device-token",
        &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        &identity(),
        1,
        PolicyCheckpoint::default(),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(verified.policy.version, 7);
    assert!(*auth_seen.lock().unwrap());
    task.abort();

    let app = Router::new().route(
        "/policy",
        get(|| async {
            Response::builder()
                .status(StatusCode::FOUND)
                .header("location", "/redirect-target")
                .body(Body::empty())
                .unwrap()
        }),
    );
    let (base, task) = start(app).await;
    assert!(matches!(
        rays_network::policy::fetch_policy(
            &format!("{base}/policy"),
            "device-token",
            &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            &identity(),
            1,
            PolicyCheckpoint::default(),
            NOW,
        )
        .await,
        Err(PolicyError::HttpStatus(StatusCode::FOUND))
    ));
    task.abort();

    let app = Router::new()
        .route("/policy", get(handler))
        .with_state(Mock(vec![b'x'; 64 * 1024 + 1], auth_seen));
    let (base, task) = start(app).await;
    assert_eq!(
        rays_network::policy::fetch_policy(
            &format!("{base}/policy"),
            "device-token",
            &URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            &identity(),
            1,
            PolicyCheckpoint::default(),
            NOW,
        )
        .await
        .unwrap_err(),
        PolicyError::TooLarge
    );
    task.abort();
}
