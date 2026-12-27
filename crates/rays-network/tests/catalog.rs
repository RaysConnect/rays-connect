use anyhow::{anyhow, Result};
use async_trait::async_trait;
use rays_network::{
    catalog::{Catalog, ServerEntry},
    crypto, AccessControl, DeviceIdentity, Endpoint, Profile, Server, ServerConfig, Transport,
};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinHandle};

const TOKEN: &str = "catalog-device-token-integration-0123456789";

struct Enrolled {
    token: String,
    device_public_key: String,
}
#[async_trait]
impl AccessControl for Enrolled {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity> {
        if token != self.token {
            return Err(anyhow!("unknown token"));
        }
        Ok(DeviceIdentity {
            id: "catalog-test-device".into(),
            public_key: self.device_public_key.clone(),
        })
    }
    async fn lease(&self, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
    async fn charge(&self, _: &str, _: usize) -> Result<()> {
        Ok(())
    }
    async fn release(&self, _: &str) {}
}

struct Running {
    server: Server,
    task: JoinHandle<()>,
    url: String,
    public_key: String,
    device_private_key: String,
}
impl Running {
    fn profile(&self, id: &str) -> Profile {
        Profile {
            secret: false,
            version: 1,
            name: format!("{id} profile"),
            server_public_key: self.public_key.clone(),
            device_private_key: self.device_private_key.clone(),
            tunnel_token: TOKEN.into(),
            endpoints: vec![Endpoint {
                id: "primary".into(),
                url: self.url.clone(),
                transport: Transport::Websocket,
                certificate_der: None,
                ingress_token: None,
            }],
            manual_endpoint: Some("primary".into()),
            policy: None,
        }
    }
    async fn stop(self) {
        self.server.shutdown();
        self.task.abort();
    }
}

async fn start_server() -> Result<Running> {
    let (private_key, public_key) = crypto::keypair()?;
    let (device_private_key, device_public_key) = crypto::keypair()?;
    let server = Server::new(
        ServerConfig {
            private_key: hex::decode(private_key)?,
            allow_private_targets: true,
            max_carriers: 64,
            max_flows: 32,
        },
        Arc::new(Enrolled {
            token: TOKEN.into(),
            device_public_key,
        }),
    )?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let state = server.clone();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, state.router()).await;
    });
    let running = Running {
        server,
        task,
        url: format!("ws://{address}/transport/v1/ws"),
        public_key,
        device_private_key,
    };
    let ready_until = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if rays_network::client::probe_profile(&running.profile("readiness"))
            .await
            .is_ok()
        {
            break;
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < ready_until,
            "test server did not become probe-ready"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(running)
}

fn entry(id: &str, profile: Profile) -> ServerEntry {
    ServerEntry {
        id: id.into(),
        profile,
    }
}
fn catalog(servers: Vec<ServerEntry>, manual_server: Option<&str>) -> Catalog {
    Catalog {
        version: 1,
        servers,
        manual_server: manual_server.map(str::to_owned),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn catalog_selects_authenticated_servers_and_manual_selection_is_strict() -> Result<()> {
    let first = start_server().await?;
    let second = start_server().await?;
    let automatic = catalog(
        vec![
            entry("first", first.profile("first")),
            entry("second", second.profile("second")),
        ],
        None,
    );
    let selected = automatic.choose_server().await?;
    assert!(selected.id == "first" || selected.id == "second");
    assert!(selected.latency < Duration::from_secs(3));

    let manual = catalog(automatic.servers.clone(), Some("second"));
    let pinned = manual.choose_server().await?;
    assert_eq!(pinned.id, "second");
    assert_eq!(pinned.profile.server_public_key, second.public_key);

    let mut offline = first.profile("offline");
    offline.endpoints[0].url = "ws://127.0.0.1:1/transport/v1/ws".into();
    let manual_unreachable = catalog(
        vec![
            entry("offline", offline),
            entry("online", second.profile("online")),
        ],
        Some("offline"),
    );
    assert!(
        manual_unreachable.choose_server().await.is_err(),
        "manual server must not fall back"
    );
    first.stop().await;
    second.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_noise_key_and_unreachable_servers_never_succeed_synthetically() -> Result<()> {
    let server = start_server().await?;
    let (_, wrong_public) = crypto::keypair()?;
    let wrong_key_profile = Profile {
        secret: false,
        version: 1,
        name: "wrong key".into(),
        server_public_key: wrong_public,
        device_private_key: server.device_private_key.clone(),
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "wrong".into(),
            url: server.url.clone(),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: None,
        }],
        manual_endpoint: Some("wrong".into()),
        policy: None,
    };
    let mut offline = server.profile("offline");
    offline.endpoints[0].url = "ws://127.0.0.1:1/transport/v1/ws".into();
    let bad = catalog(
        vec![
            entry("wrong-key", wrong_key_profile),
            entry("offline", offline),
        ],
        None,
    );
    assert!(
        bad.choose_server().await.is_err(),
        "no authenticated server should be reported as success"
    );
    let valid = catalog(vec![entry("good", server.profile("good"))], None);
    assert_eq!(valid.choose_server().await?.id, "good");
    server.stop().await;
    Ok(())
}

#[test]
fn catalog_validation_and_debug_do_not_expose_profile_secrets() -> Result<()> {
    let profile = redaction_profile()?;
    let duplicate = catalog(
        vec![entry("one", profile.clone()), entry("one", profile.clone())],
        None,
    );
    assert!(duplicate.validate().is_err());
    let value = serde_json::to_value(catalog(vec![entry("one", profile.clone())], Some("one")))?;
    let mut unknown = value.clone();
    unknown["unexpected"] = serde_json::json!(true);
    assert!(Catalog::parse(&unknown.to_string()).is_err());
    let invalid_manual = catalog(vec![entry("one", profile.clone())], Some("missing"));
    assert!(invalid_manual.validate().is_err());
    let redacted = format!("{:?}", catalog(vec![entry("one", profile)], Some("one")));
    assert!(!redacted.contains(TOKEN));
    assert!(!redacted.contains(&"22".repeat(32)));
    assert!(!redacted.contains("catalog-ingress-secret"));
    Ok(())
}

fn redaction_profile() -> Result<Profile> {
    let (_, public) = crypto::keypair()?;
    Ok(Profile {
        secret: false,
        version: 1,
        name: "redaction".into(),
        server_public_key: public,
        device_private_key: "22".repeat(32),
        tunnel_token: TOKEN.into(),
        endpoints: vec![Endpoint {
            id: "ws".into(),
            url: "ws://127.0.0.1:4321/transport/v1/ws".into(),
            transport: Transport::Websocket,
            certificate_der: None,
            ingress_token: Some("catalog-ingress-secret-0123456789".into()),
        }],
        manual_endpoint: None,
        policy: None,
    })
}
