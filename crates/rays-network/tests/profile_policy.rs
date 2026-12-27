use anyhow::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use rays_network::{
    policy::{ClientPolicy, PolicyCheckpoint},
    profile::PolicySource,
    Endpoint, Profile, Transport,
};
use std::{
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, task::JoinHandle};

const TOKEN: &str = "policy-test-tunnel-bearer-token-123456";
#[tokio::test]
async fn policy_fails_over_on_network_errors_but_preserves_identity_rejection() -> Result<()> {
    let noise = [0x11; 32];
    let (good, pin, good_task) = signed_policy(
        noise,
        vec!["https://approved.example".into()],
        vec!["websocket"],
        120,
    )
    .await?;
    let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = dead.local_addr()?;
    drop(dead);
    let mut source = PolicySource::new(format!("http://{addr}/policy"), pin.clone(), 1);
    source.fallback_urls.push(good.clone());
    let p = profile(
        noise,
        source,
        vec![endpoint(
            "candidate",
            "wss://approved.example/transport/v1/ws",
            Transport::Websocket,
        )],
        None,
    );
    let accepted = p.refresh_policy().await?;
    assert_eq!(accepted.policy.as_ref().unwrap().url, good);
    accepted.ensure_policy_current()?;
    let (wrong, _, wrong_task) = signed_policy(
        [0x99; 32],
        vec!["https://approved.example".into()],
        vec!["websocket"],
        120,
    )
    .await?;
    let mut source = PolicySource::new(wrong, pin, 1);
    source.fallback_urls.push(good);
    assert!(profile(noise, source, p.endpoints.clone(), None)
        .refresh_policy()
        .await
        .is_err());
    good_task.abort();
    wrong_task.abort();
    Ok(())
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn profile(
    noise: [u8; 32],
    source: PolicySource,
    endpoints: Vec<Endpoint>,
    manual_endpoint: Option<String>,
) -> Profile {
    Profile {
        secret: false,
        version: 1,
        name: "policy test".into(),
        server_public_key: hex::encode(noise),
        device_private_key: "22".repeat(32),
        tunnel_token: TOKEN.into(),
        endpoints,
        manual_endpoint,
        policy: Some(source),
    }
}
fn endpoint(id: &str, url: &str, transport: Transport) -> Endpoint {
    Endpoint {
        id: id.into(),
        url: url.into(),
        transport,
        certificate_der: None,
        ingress_token: None,
    }
}

async fn signed_policy(
    noise: [u8; 32],
    endpoints: Vec<String>,
    transports: Vec<&str>,
    expires_in: i64,
) -> Result<(String, String, JoinHandle<()>)> {
    let signing = SigningKey::from_bytes(&[0x43; 32]);
    let public_key = URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes());
    let issued_at = now();
    let policy = ClientPolicy {
        direct_endpoints: Vec::new(),
        version: 2,
        issued_at,
        expires_at: issued_at + expires_in,
        endpoints,
        server_identity: Some(hex::encode(noise)),
        transports: transports.into_iter().map(str::to_owned).collect(),
    };
    let canonical = serde_json::to_vec(&policy)?;
    let signature = URL_SAFE_NO_PAD.encode(signing.sign(&canonical).to_bytes());
    let body = serde_json::to_vec(
        &serde_json::json!({ "policy": policy, "signature": signature, "public_key": public_key }),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let app = axum::Router::new().route(
        "/signed",
        axum::routing::get(move || {
            let body = body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    );
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{address}/signed"), public_key, task))
}

#[tokio::test]
async fn refresh_filters_endpoints_and_adds_policy_transports() -> Result<()> {
    let noise = [0x11; 32];
    let (url, pin, task) = signed_policy(
        noise,
        vec![
            "https://approved.example".into(),
            "https://new.example".into(),
        ],
        vec!["websocket", "https_polling"],
        120,
    )
    .await?;
    let mut approved = endpoint(
        "approved-ws",
        "wss://approved.example/transport/v1/ws",
        Transport::Websocket,
    );
    approved.ingress_token = Some("preserved-ingress-secret-123456789".into());
    let stale = endpoint(
        "old",
        "wss://old.example/transport/v1/ws",
        Transport::Websocket,
    );
    let source = PolicySource::new(url, pin, 1);
    let refreshed = profile(noise, source, vec![approved, stale], None)
        .refresh_policy()
        .await?;
    refreshed.ensure_policy_current()?;
    assert!(refreshed
        .endpoints
        .iter()
        .any(|e| e.id == "approved-ws" && e.ingress_token.is_some()));
    assert!(!refreshed.endpoints.iter().any(|e| e.id == "old"));
    assert!(refreshed
        .endpoints
        .iter()
        .any(|e| e.transport == Transport::HttpsPolling
            && e.url == "https://approved.example/transport/v1/poll"));
    assert!(refreshed
        .endpoints
        .iter()
        .any(|e| e.transport == Transport::Websocket && e.id.starts_with("policy-websocket-")));
    assert_eq!(
        refreshed
            .endpoints
            .iter()
            .filter(|e| e.url == "wss://approved.example/transport/v1/ws")
            .count(),
        1
    );
    task.abort();
    Ok(())
}

#[tokio::test]
async fn policy_rejects_manual_removal_wrong_pin_and_wrong_exit_identity() -> Result<()> {
    let noise = [0x11; 32];
    let (url, pin, task) = signed_policy(
        noise,
        vec!["https://approved.example".into()],
        vec!["websocket"],
        120,
    )
    .await?;
    let source = PolicySource::new(url.clone(), pin.clone(), 1);
    let manual = profile(
        noise,
        source,
        vec![endpoint(
            "pinned",
            "wss://old.example/transport/v1/ws",
            Transport::Websocket,
        )],
        Some("pinned".into()),
    );
    assert!(
        manual.refresh_policy().await.is_err(),
        "manual endpoint removal must fail closed"
    );

    let wrong_pin = PolicySource::new(url.clone(), URL_SAFE_NO_PAD.encode([0x55; 32]), 1);
    assert!(profile(
        noise,
        wrong_pin,
        vec![endpoint(
            "old",
            "wss://old.example/transport/v1/ws",
            Transport::Websocket
        )],
        None
    )
    .refresh_policy()
    .await
    .is_err());

    let other_noise = [0x33; 32];
    let (wrong_identity_url, same_pin, identity_task) = signed_policy(
        other_noise,
        vec!["https://approved.example".into()],
        vec!["websocket"],
        120,
    )
    .await?;
    let wrong_identity = PolicySource::new(wrong_identity_url, same_pin, 1);
    assert!(profile(
        noise,
        wrong_identity,
        vec![endpoint(
            "old",
            "wss://old.example/transport/v1/ws",
            Transport::Websocket
        )],
        None
    )
    .refresh_policy()
    .await
    .is_err());
    task.abort();
    identity_task.abort();
    Ok(())
}

#[tokio::test]
async fn active_policy_expires_and_cannot_be_forged_by_profile_json() -> Result<()> {
    let noise = [0x11; 32];
    let lifetime = 2;
    let (url, pin, task) = signed_policy(
        noise,
        vec!["https://approved.example".into()],
        vec!["websocket"],
        lifetime,
    )
    .await?;
    let refreshed = profile(
        noise,
        PolicySource::new(url, pin, 1),
        vec![endpoint(
            "old",
            "wss://old.example/transport/v1/ws",
            Transport::Websocket,
        )],
        None,
    )
    .refresh_policy()
    .await?;
    let expires_at = refreshed.policy.as_ref().unwrap().checkpoint.issued_at + lifetime;
    // Test the signed wall-clock boundary even when the VM clock is adjusted.
    tokio::time::timeout(std::time::Duration::from_secs(8), async {
        while now() < expires_at {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await?;
    assert!(refreshed.ensure_policy_current().is_err());

    let mut json = serde_json::to_value(profile(
        noise,
        PolicySource::new(
            "http://127.0.0.1:8000/policy".into(),
            URL_SAFE_NO_PAD.encode([0x44; 32]),
            0,
        ),
        vec![endpoint("x", "wss://x.example/path", Transport::Websocket)],
        None,
    ))?;
    json["policy"]["active"] = serde_json::json!({ "expires_at": now() + 1000 });
    assert!(
        Profile::parse(&json.to_string()).is_err(),
        "serialized active state must be rejected"
    );
    task.abort();
    Ok(())
}

#[test]
fn invalid_policy_source_is_rejected() {
    let p = profile(
        [0x11; 32],
        PolicySource::new(
            "http://public.example/policy".into(),
            URL_SAFE_NO_PAD.encode([0x44; 32]),
            0,
        ),
        vec![endpoint("x", "wss://x.example/path", Transport::Websocket)],
        None,
    );
    assert!(p.validate().is_err());
    let mut source = PolicySource::new(
        "https://control.example/policy?token=secret".into(),
        URL_SAFE_NO_PAD.encode([0x44; 32]),
        0,
    );
    source.checkpoint = PolicyCheckpoint {
        version: 1,
        issued_at: -1,
    };
    assert!(profile(
        [0x11; 32],
        source,
        vec![endpoint("x", "wss://x.example/path", Transport::Websocket)],
        None
    )
    .validate()
    .is_err());
}

#[tokio::test]
async fn checkpoint_failure_prevents_listener_and_verified_policy_is_persisted() -> Result<()> {
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    let noise = [0x11; 32];
    let (url, pin, task) = signed_policy(
        noise,
        vec!["https://approved.example".into()],
        vec!["websocket"],
        120,
    )
    .await?;
    let p = profile(
        noise,
        PolicySource::new(url, pin, 1),
        vec![endpoint(
            "approved",
            "wss://approved.example/transport/v1/ws",
            Transport::Websocket,
        )],
        Some("approved".into()),
    );
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = reservation.local_addr()?;
    drop(reservation);
    let seen = Arc::new(AtomicU64::new(0));
    let observed = seen.clone();
    let denied = rays_network::client::start_with_checkpoint(p.clone(), address, move |verified| {
        verified.ensure_policy_current()?;
        observed.store(
            verified.policy.as_ref().unwrap().checkpoint.version,
            Ordering::SeqCst,
        );
        anyhow::bail!("storage unavailable")
    })
    .await;
    assert!(denied.is_err());
    assert_eq!(seen.load(Ordering::SeqCst), 2);
    assert!(
        tokio::net::TcpStream::connect(address).await.is_err(),
        "failed durable write must not open SOCKS admission"
    );
    let accepted = rays_network::client::start_with_checkpoint(p, address, move |verified| {
        verified.ensure_policy_current()?;
        assert_eq!(verified.policy.as_ref().unwrap().checkpoint.version, 2);
        Ok(())
    })
    .await?;
    assert!(tokio::net::TcpStream::connect(address).await.is_ok());
    accepted.stop().await?;
    task.abort();
    Ok(())
}

#[tokio::test]
async fn worker_quota_limit_falls_back_to_signed_tunnel_policy() -> Result<()> {
    let noise = [0x11; 32];
    let (good, pin, good_task) = signed_policy(
        noise,
        vec!["https://tunnel.example".into()],
        vec!["websocket", "https_polling"],
        120,
    )
    .await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let app = axum::Router::new().route(
        "/policy",
        axum::routing::get(|| async {
            (
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "error code: 1027",
            )
        }),
    );
    let limited_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let mut source = PolicySource::new(format!("http://{address}/policy"), pin, 1);
    source.fallback_urls.push(good.clone());
    let accepted = profile(
        noise,
        source,
        vec![endpoint(
            "old",
            "wss://old.example/transport/v1/ws",
            Transport::Websocket,
        )],
        None,
    )
    .refresh_policy()
    .await?;
    assert_eq!(accepted.policy.as_ref().unwrap().url, good);
    assert!(accepted
        .endpoints
        .iter()
        .all(|e| e.url.contains("tunnel.example")));
    assert!(accepted
        .endpoints
        .iter()
        .any(|e| e.transport == Transport::Websocket));
    accepted.ensure_policy_current()?;
    limited_task.abort();
    good_task.abort();
    Ok(())
}
