use anyhow::{ensure, Result};
use rays_runtime::{start, ServerOptions};
use std::{path::Path, time::Duration};
use tokio::{net::TcpListener, time::timeout};

fn options(path: &Path) -> ServerOptions {
    ServerOptions {
        limits: rays_runtime::ServerLimits::default(),
        listen: "127.0.0.1:0".parse().unwrap(),
        state_dir: path.to_owned(),
        web_dir: None,
        public_base: None,
        admin_password: "lifecycle-test-password".into(),
        totp_seed: None,
        allow_private_targets: false,
        egress_socks: None,
        direct: Default::default(),
        native_listeners: None,
        extra_public_origins: Vec::new(),
    }
}

#[tokio::test]
async fn configured_admission_limits_reach_the_network_engine() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let mut configured = options(directory.path());
    configured.limits = rays_runtime::ServerLimits {
        max_carriers: 300,
        max_flows: 200,
    };
    let handle = start(configured).await?;
    let response = reqwest::get(format!("http://{}/health", handle.address)).await?;
    ensure!(
        response.status().is_success(),
        "configured origin unavailable"
    );
    timeout(Duration::from_secs(3), handle.stop()).await??;
    for (carriers, flows) in [(0, 64), (64, 0), (1_000_001, 64), (64, 1_000_001)] {
        let mut invalid = options(directory.path());
        invalid.limits = rays_runtime::ServerLimits {
            max_carriers: carriers,
            max_flows: flows,
        };
        ensure!(
            start(invalid).await.is_err(),
            "invalid admission limit accepted"
        );
    }
    Ok(())
}

#[tokio::test]
async fn origin_stop_releases_port_and_restart_preserves_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let first = start(options(dir.path())).await?;
    let address = first.address;
    let key = first.server_public_key.clone();
    let response = reqwest::get(format!("http://{address}/health")).await?;
    ensure!(response.status().is_success(), "origin health unavailable");
    timeout(Duration::from_secs(3), first.stop()).await??;
    let rebound = TcpListener::bind(address).await?;
    drop(rebound);
    let second = start(options(dir.path())).await?;
    ensure!(
        second.server_public_key == key,
        "exit identity changed on restart"
    );
    timeout(Duration::from_secs(3), second.stop()).await??;
    Ok(())
}

#[tokio::test]
async fn dropping_origin_handle_stops_listener_and_public_bind_is_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let handle = start(options(dir.path())).await?;
    let address = handle.address;
    drop(handle);
    timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(listener) = TcpListener::bind(address).await {
                drop(listener);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let mut public = options(dir.path());
    public.listen = "0.0.0.0:8765".parse()?;
    ensure!(start(public).await.is_err(), "public origin bind accepted");
    Ok(())
}

#[tokio::test]
async fn native_ui_preflight_is_allowed_without_cookies_and_other_origins_are_rejected(
) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let handle = start(options(directory.path())).await?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()?;
    let url = format!("http://{}/api/v1/login", handle.address);
    for origin in [
        "tauri://localhost",
        "http://tauri.localhost",
        "http://127.0.0.1:4173",
    ] {
        let preflight = client
            .request(reqwest::Method::OPTIONS, &url)
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "authorization,content-type",
            )
            .send()
            .await?;
        ensure!(
            preflight
                .headers()
                .get("access-control-allow-origin")
                .is_some_and(|value| value == origin),
            "native UI origin was denied"
        );
        ensure!(
            !preflight
                .headers()
                .contains_key("access-control-allow-credentials"),
            "CORS must not grant cookies"
        );
        let response = client
            .post(&url)
            .header("origin", origin)
            .json(&serde_json::json!({"password":"lifecycle-test-password"}))
            .send()
            .await?;
        ensure!(response.status().is_success(), "cross-origin login failed");
        ensure!(
            response
                .headers()
                .get("access-control-allow-origin")
                .is_some_and(|value| value == origin),
            "login omitted allowed UI origin"
        );
    }
    let rejected = client
        .request(reqwest::Method::OPTIONS, &url)
        .header("origin", "https://untrusted.example")
        .header("access-control-request-method", "POST")
        .send()
        .await?;
    ensure!(
        !rejected
            .headers()
            .contains_key("access-control-allow-origin"),
        "untrusted UI origin accepted"
    );
    handle.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_tls_and_quic_share_registered_device_identity_and_release_ports() -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rays_network::{client, crypto, Endpoint, Profile, Transport};
    use rcgen::{CertificateParams, KeyPair};
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
    };

    let directory = tempfile::tempdir()?;
    let control = rays_control::ControlStore::open(directory.path().join("control.db"))?;
    let user = control.create_user("native transport test", 10_000_000, None, 1)?;
    let enrollment = control.issue_enrollment(&user, 300)?;
    let (device_private, device_public) = crypto::keypair()?;

    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )));
    let tls_key = KeyPair::generate()?;
    let certificate = params.self_signed(&tls_key)?;
    let certificate_der = certificate.der().to_vec();
    let certificate_pin = STANDARD.encode(&certificate_der);
    let private_key_pkcs8_der = tls_key.serialize_der();

    let mut native_options = options(directory.path());
    native_options.allow_private_targets = true;
    native_options.public_base = Some("https://edge.example.test".into());
    let ephemeral = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    native_options.direct = rays_runtime::DirectListeners {
        enabled: true,
        tls13_only: false,
        tcp: vec![ephemeral, ephemeral],
        smtp: Some(ephemeral),
        http: Some(ephemeral),
        http3: Some(ephemeral),
        public_ip: Some(Ipv4Addr::LOCALHOST.into()),
    };
    native_options.native_listeners = Some(rays_runtime::NativeListeners {
        tls_listen: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        quic_listen: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        certificate_der: certificate_der.clone(),
        private_key_pkcs8_der: private_key_pkcs8_der.clone(),
    });
    let handle = start(native_options).await?;
    let tls_address = handle.tls_address.expect("TLS listener enabled");
    let quic_address = handle.quic_address.expect("QUIC listener enabled");

    let enrollment_response = reqwest::Client::new()
        .post(format!("http://{}/api/v1/enroll", handle.address))
        .json(&serde_json::json!({"token": enrollment, "public_key": device_public}))
        .send()
        .await?;
    ensure!(
        enrollment_response.status().is_success(),
        "device enrollment failed"
    );
    let enrollment_body: serde_json::Value = enrollment_response.json().await?;
    let tunnel_token = enrollment_body["tunnel_token"].as_str().unwrap().to_owned();

    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_address = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });

    let origin = format!("http://{}", handle.address);
    handle
        .policy_controller()
        .update_policy_endpoints(vec![origin.clone()])?;
    let policy_url = format!("{origin}/api/v1/policy");
    let old_policy: serde_json::Value = reqwest::Client::new()
        .get(&policy_url)
        .bearer_auth(&tunnel_token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        old_policy["policy"].get("direct_endpoints").is_none(),
        "legacy policy changed"
    );
    let direct_v1: serde_json::Value = reqwest::Client::new()
        .get(&policy_url)
        .bearer_auth(&tunnel_token)
        .header("x-rays-direct-policy", "1")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let old_direct = direct_v1["policy"]["direct_endpoints"].as_array().unwrap();
    ensure!(
        old_direct.len() == 10 && old_direct.iter().all(|e| e["transport"] != "http2_connect"),
        "v1 client received an incompatible signed transport"
    );
    let policy_key = handle.policy_controller().policy_public_key().unwrap();
    let base_profile = Profile {
        secret: false,
        version: 1,
        name: "direct transport qualification".into(),
        server_public_key: handle.server_public_key.clone(),
        device_private_key: device_private.clone(),
        tunnel_token: tunnel_token.clone(),
        endpoints: vec![Endpoint {
            id: "edge".into(),
            url: format!("ws://{}/transport/v1/ws", handle.address),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: None,
        policy: Some(rays_network::profile::PolicySource::new(
            policy_url, policy_key, 0,
        )),
    };
    let signed = base_profile.refresh_policy().await?;
    let expected = [
        "smtp",
        "tcp",
        "tls",
        "http",
        "tls-2",
        "tcp-2",
        "http-2",
        "http-3",
        "quic",
        "tls-3",
        "h2-connect",
    ];
    for id in expected {
        ensure!(
            signed.endpoints.iter().any(|endpoint| endpoint.id == id),
            "missing {id} from signed policy"
        );
    }
    let mut automatic = signed.clone();
    automatic
        .endpoints
        .retain(|endpoint| expected.contains(&endpoint.id.as_str()));
    let mut fallback = signed.clone();
    fallback
        .endpoints
        .retain(|endpoint| endpoint.id == "edge" || endpoint.id == "tcp");
    let dead_listener = TcpListener::bind(ephemeral).await?;
    let dead_address = dead_listener.local_addr()?;
    drop(dead_listener);
    fallback
        .endpoints
        .iter_mut()
        .find(|endpoint| endpoint.id == "tcp")
        .unwrap()
        .url = format!("tcp://{dead_address}");
    fallback.endpoints.reverse();
    let direct_http = signed
        .endpoints
        .iter()
        .find(|endpoint| endpoint.id == "http")
        .unwrap();
    let admin_status = reqwest::get(format!("{}/api/v1/server-info", direct_http.url))
        .await?
        .status();
    ensure!(
        admin_status == reqwest::StatusCode::NOT_FOUND,
        "direct HTTP exposed the admin API"
    );

    let legacy = [
        (
            "native-tls",
            Transport::Tls,
            format!("tls://localhost:{}", tls_address.port()),
        ),
        (
            "native-quic",
            Transport::Quic,
            format!("quic://localhost:{}", quic_address.port()),
        ),
    ]
    .into_iter()
    .map(|(id, transport, url)| Endpoint {
        id: id.into(),
        url,
        transport,
        certificate_der: Some(certificate_pin.clone()),
        ingress_token: None,
    });
    // Include both protected ingress types, both native modes and every
    // advertised direct mode. Do not equate transport registry entries with
    // working endpoints without a real authenticated round trip.
    let mut survey = signed.clone();
    survey.policy = None;
    survey.endpoints.extend(legacy.clone());
    survey.manual_endpoint = Some("tls-3".into());
    let single = client::probe_transports(&survey, Default::default()).await?;
    ensure!(
        single.measurements.len() == 1 && single.selected.as_deref() == Some("tls-3"),
        "pin ignored"
    );
    let report = client::probe_transports(
        &survey,
        client::ProbeOptions {
            all: true,
            samples: 2,
            ..Default::default()
        },
    )
    .await?;
    ensure!(
        report.selected.is_some()
            && report
                .measurements
                .iter()
                .all(|m| m.failure.is_none() && m.successful == 2),
        "some transports failed: {report:?}"
    );
    let kinds = report
        .measurements
        .iter()
        .map(|m| serde_json::to_string(&m.transport).unwrap())
        .collect::<std::collections::HashSet<_>>();
    ensure!(
        kinds.len()
            == rays_network::registry::catalog()
                .iter()
                .filter(|c| c.state == "implemented")
                .count(),
        "survey incomplete: {kinds:?}"
    );
    let output = serde_json::to_string(&report)?;
    ensure!(
        !output.contains(&tunnel_token)
            && !output.contains(&device_private)
            && !output.contains(&certificate_pin),
        "probe leaked credentials"
    );
    let direct = signed
        .endpoints
        .iter()
        .filter(|endpoint| expected.contains(&endpoint.id.as_str()))
        .cloned();
    let pinned = legacy.chain(direct).map(|endpoint| {
        let id = endpoint.id.clone();
        let mut profile = base_profile.clone();
        profile.endpoints = vec![endpoint];
        profile.manual_endpoint = Some(id.clone());
        profile.policy = None;
        (id, profile)
    });
    let automatic = [
        ("automatic direct".to_owned(), automatic),
        ("automatic fallback".to_owned(), fallback),
    ];
    for (id, profile) in pinned.chain(automatic) {
        let client = client::start(profile, "127.0.0.1:0".parse()?).await?;
        let socks_address: SocketAddr = client
            .status
            .borrow()
            .socks_address
            .as_deref()
            .unwrap()
            .parse()?;
        let mut stream = TcpStream::connect(socks_address).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        ensure!(method == [5, 0], "SOCKS authentication negotiation failed");
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        request.extend_from_slice(&echo_address.port().to_be_bytes());
        stream.write_all(&request).await?;
        let mut reply = [0; 10];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
        ensure!(
            reply[1] == 0,
            "registered device failed to authenticate over {id}"
        );
        let payload: Vec<u8> = format!("registered device through {id}")
            .bytes()
            .cycle()
            .take(64 * 1024)
            .collect();
        stream.write_all(&payload).await?;
        let mut echoed = vec![0; payload.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut echoed)).await??;
        ensure!(echoed == payload, "Noise stream failed over {id}");
        let selected = client.status.borrow().endpoint.clone();
        if id == "automatic direct" {
            ensure!(
                selected.as_deref().is_some_and(|id| expected.contains(&id)),
                "automatic selection missed direct ingress"
            );
        } else if id == "automatic fallback" {
            ensure!(
                selected.as_deref() == Some("edge"),
                "automatic selection missed the protected fallback"
            );
        }
        drop(stream);
        client.stop().await?;
    }

    handle
        .policy_controller()
        .set_direct_policy_endpoints(Vec::new())?;
    let mut withdrawn = signed.clone();
    withdrawn.manual_endpoint = Some("h2-connect".into());
    ensure!(
        withdrawn.refresh_policy().await.is_err(),
        "withdrawn pin silently switched endpoints"
    );
    let protected = signed.refresh_policy().await?;
    ensure!(
        protected.endpoints.iter().all(|endpoint| matches!(
            endpoint.transport,
            Transport::Websocket | Transport::HttpsPolling
        )),
        "direct endpoints remained selectable after withdrawal"
    );
    client::probe_profile(&protected).await?;

    timeout(Duration::from_secs(5), handle.stop()).await??;
    echo_task.abort();
    let rebound_tls = TcpListener::bind(tls_address).await?;
    drop(rebound_tls);
    let rebound_quic = UdpSocket::bind(quic_address).await?;
    drop(rebound_quic);
    Ok(())
}

#[tokio::test]
async fn native_listener_invalid_key_and_occupied_binds_fail_startup() -> Result<()> {
    use rcgen::{CertificateParams, KeyPair};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    let directory = tempfile::tempdir()?;
    let key = KeyPair::generate()?;
    let cert = CertificateParams::new(vec!["localhost".into()])?.self_signed(&key)?;
    let certificate_der = cert.der().to_vec();
    let key_der = key.serialize_der();

    let mut invalid = options(directory.path());
    invalid.native_listeners = Some(rays_runtime::NativeListeners {
        tls_listen: Some("127.0.0.1:0".parse()?),
        quic_listen: None,
        certificate_der: certificate_der.clone(),
        private_key_pkcs8_der: vec![0, 1, 2],
    });
    ensure!(
        start(invalid).await.is_err(),
        "invalid native TLS key passed startup"
    );

    let occupied_tls = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut tls_conflict = options(directory.path());
    tls_conflict.native_listeners = Some(rays_runtime::NativeListeners {
        tls_listen: Some(occupied_tls.local_addr()?),
        quic_listen: None,
        certificate_der: certificate_der.clone(),
        private_key_pkcs8_der: key_der.clone(),
    });
    ensure!(
        start(tls_conflict).await.is_err(),
        "occupied TLS address passed startup"
    );
    drop(occupied_tls);

    let occupied_quic = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut quic_conflict = options(directory.path());
    quic_conflict.native_listeners = Some(rays_runtime::NativeListeners {
        tls_listen: None,
        quic_listen: Some(occupied_quic.local_addr()?),
        certificate_der,
        private_key_pkcs8_der: key_der,
    });
    ensure!(
        start(quic_conflict).await.is_err(),
        "occupied QUIC address passed startup"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn concurrent_devices_settle_exact_accounting_without_cross_device_loss() -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rays_network::{client, crypto, Endpoint, Profile, Transport};
    use rcgen::{CertificateParams, KeyPair};
    use std::net::{Ipv4Addr, SocketAddr};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    let directory = tempfile::tempdir()?;
    let control = rays_control::ControlStore::open(directory.path().join("control.db"))?;
    let user = control.create_user("concurrent accounting", 2_000_000, None, 2)?;
    let (device1_private, device1_public) = crypto::keypair()?;
    let (device2_private, device2_public) = crypto::keypair()?;
    let enrollment1 = control.issue_enrollment(&user, 300)?;
    let enrollment2 = control.issue_enrollment(&user, 300)?;
    let mut params = CertificateParams::new(vec!["localhost".into()])?;
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )));
    let key = KeyPair::generate()?;
    let certificate = params.self_signed(&key)?;
    let certificate_der = certificate.der().to_vec();
    let mut server_options = options(directory.path());
    server_options.allow_private_targets = true;
    server_options.native_listeners = Some(rays_runtime::NativeListeners {
        tls_listen: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        quic_listen: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        certificate_der: certificate_der.clone(),
        private_key_pkcs8_der: key.serialize_der(),
    });
    let server = start(server_options).await?;
    let tls_address = server.tls_address.unwrap();
    let quic_address = server.quic_address.unwrap();
    let http = reqwest::Client::new();
    let register = |token: String, public_key: String| {
        let http = http.clone();
        let url = format!("http://{}/api/v1/enroll", server.address);
        async move {
            let response = http
                .post(url)
                .json(&serde_json::json!({"token":token,"public_key":public_key}))
                .send()
                .await?;
            ensure!(response.status().is_success(), "device enrollment failed");
            let body: serde_json::Value = response.json().await?;
            Ok::<String, anyhow::Error>(body["tunnel_token"].as_str().unwrap().to_owned())
        }
    };
    let (token1, token2) = tokio::try_join!(
        register(enrollment1, device1_public),
        register(enrollment2, device2_public)
    )?;

    let make_profile =
        |id: &str, transport: Transport, url: String, private_key: String, token: String| Profile {
            secret: false,
            version: 1,
            name: format!("{id} concurrency test"),
            server_public_key: server.server_public_key.clone(),
            device_private_key: private_key,
            tunnel_token: token,
            endpoints: vec![Endpoint {
                id: id.into(),
                url,
                transport,
                certificate_der: Some(STANDARD.encode(&certificate_der)),
                ingress_token: None,
            }],
            manual_endpoint: Some(id.into()),
            policy: None,
        };
    let profile1 = make_profile(
        "tls-device",
        Transport::Tls,
        format!("tls://localhost:{}", tls_address.port()),
        device1_private,
        token1,
    );
    let profile2 = make_profile(
        "quic-device",
        Transport::Quic,
        format!("quic://localhost:{}", quic_address.port()),
        device2_private,
        token2,
    );
    let client1 = client::start(profile1, "127.0.0.1:0".parse()?).await?;
    let client2 = client::start(profile2, "127.0.0.1:0".parse()?).await?;
    let socks1: SocketAddr = client1
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let socks2: SocketAddr = client2
        .status
        .borrow()
        .socks_address
        .as_deref()
        .unwrap()
        .parse()?;
    let echo_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_address = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    async fn transfer(
        socks: SocketAddr,
        target: SocketAddr,
        size: usize,
        marker: u8,
    ) -> Result<()> {
        let mut stream = TcpStream::connect(socks).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0; 2];
        stream.read_exact(&mut method).await?;
        ensure!(method == [5, 0], "SOCKS negotiation failed");
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await?;
        let mut reply = [0; 10];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
        ensure!(reply[1] == 0, "SOCKS CONNECT failed");
        let payload = vec![marker; size];
        stream.write_all(&payload).await?;
        let mut received = vec![0; size];
        timeout(Duration::from_secs(30), stream.read_exact(&mut received)).await??;
        ensure!(received == payload, "concurrent echo payload changed");
        Ok(())
    }
    let size1 = 32 * 1024;
    let size2 = 32 * 1024;
    tokio::try_join!(
        transfer(socks1, echo_address, size1, 0x35),
        transfer(socks2, echo_address, size2, 0xa7),
    )?;
    tokio::try_join!(client1.stop(), client2.stop())?;
    timeout(Duration::from_secs(5), server.stop()).await??;
    echo_task.abort();
    let report = control.usage_report()?;
    let user_report = report.iter().find(|entry| entry.user_id == user).unwrap();
    ensure!(
        user_report.used_bytes == 2 * (size1 + size2) as u64,
        "concurrent device usage was misaccounted: {}",
        user_report.used_bytes
    );
    Ok(())
}
