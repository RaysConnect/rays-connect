use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const ADMIN_PASSWORD: &str = "test-only-admin-password-92";

fn clear_proxy_env(command: &mut Command) {
    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
}

struct Process(Child);

impl Process {
    fn spawn(mut command: Command) -> Self {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
        }
        let child = command
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        Self(child)
    }

    fn stop(&mut self) {
        self.stop_with_signal(libc::SIGINT);
    }

    fn stop_with_signal(&mut self, signal: i32) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        #[cfg(unix)]
        unsafe {
            libc::kill(self.0.id() as i32, signal);
        }
        #[cfg(windows)]
        {
            let _ = signal;
            #[link(name = "kernel32")]
            extern "system" {
                fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
            }
            // CTRL_BREAK_EVENT is addressed to this test child's own group.
            unsafe {
                GenerateConsoleCtrlEvent(1, self.0.id());
            }
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if self.0.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_http(client: &reqwest::blocking::Client, url: &str) {
    let until = Instant::now() + Duration::from_secs(15);
    while Instant::now() < until {
        if let Ok(response) = client.get(url).send() {
            if response.status().is_success() {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("server did not become ready");
}

fn admin(
    client: &reqwest::blocking::Client,
    base: &str,
    token: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> reqwest::blocking::Response {
    let mut request = client
        .request(method, format!("{base}{path}"))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    request.send().unwrap()
}

fn socks_connect(address: SocketAddr, target: SocketAddrV4) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    let octets = target.ip().octets();
    stream
        .write_all(&[
            5,
            1,
            0,
            1,
            octets[0],
            octets[1],
            octets[2],
            octets[3],
            (target.port() >> 8) as u8,
            target.port() as u8,
        ])
        .unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).unwrap();
    (stream, reply[1])
}

fn start_client(profile: &Path, listen: SocketAddr) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    clear_proxy_env(&mut command);
    command.args(["client", "--profile"]).arg(profile);
    command.args(["--listen", &listen.to_string()]);
    Process::spawn(command)
}

fn start_server(state_dir: &Path, address: SocketAddr, base: &str) -> Process {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    command
        .args(["server", "--listen"])
        .arg(address.to_string())
        .args(["--state-dir"])
        .arg(state_dir)
        .args(["--public-base", base, "--allow-private-targets"])
        .env("RAYS_ADMIN_PASSWORD", ADMIN_PASSWORD);
    clear_proxy_env(&mut command);
    Process::spawn(command)
}

fn wait_tcp(address: SocketAddr) {
    let until = Instant::now() + Duration::from_secs(12);
    while Instant::now() < until {
        if TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("SOCKS client did not become ready");
}

fn echo_server() -> (SocketAddrV4, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = match listener.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        _ => unreachable!(),
    };
    let worker = thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(mut stream) = connection else { break };
            thread::spawn(move || {
                let mut buffer = [0; 16 * 1024];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(size) => {
                            if stream.write_all(&buffer[..size]).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (address, worker)
}

fn read_used(client: &reqwest::blocking::Client, base: &str, token: &str, user_id: &str) -> u64 {
    let response = admin(
        client,
        base,
        token,
        reqwest::Method::GET,
        "/api/v1/usage",
        None,
    );
    assert!(response.status().is_success());
    let rows: Value = response.json().unwrap();
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["user_id"] == user_id)
        .unwrap()["used_bytes"]
        .as_u64()
        .unwrap()
}

#[test]
fn actual_cli_enrollment_tunnel_accounting_key_binding_and_revocation() {
    let temp = TempDir::new().unwrap();
    let state_dir = temp.path().join("state");
    let base = format!("http://127.0.0.1:{}", free_port());
    let address: SocketAddr = base.trim_start_matches("http://").parse().unwrap();
    let mut server = start_server(&state_dir, address, &base);

    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .no_proxy()
        .build()
        .unwrap();
    wait_http(&http, &format!("{base}/health"));

    let login = http
        .post(format!("{base}/api/v1/login"))
        .json(&json!({"password": ADMIN_PASSWORD}))
        .send()
        .unwrap();
    assert!(login.status().is_success());
    let admin_token = login.json::<Value>().unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        admin(
            &http,
            &base,
            "arbitrary-token",
            reqwest::Method::GET,
            "/api/v1/users",
            None
        )
        .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/users"))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    let create = admin(
        &http,
        &base,
        &admin_token,
        reqwest::Method::POST,
        "/api/v1/users",
        Some(json!({"name":"e2e user","quota_bytes":524288,"max_devices":2,"expires_at":null})),
    );
    assert_eq!(create.status(), reqwest::StatusCode::CREATED);
    let user_id = create.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let enrollment = admin(
        &http,
        &base,
        &admin_token,
        reqwest::Method::POST,
        &format!("/api/v1/users/{user_id}/enrollment"),
        Some(json!({"ttl_seconds":300})),
    );
    assert_eq!(enrollment.status(), reqwest::StatusCode::CREATED);
    let enrollment_token = enrollment.json::<Value>().unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let server_info: Value = http
        .get(format!("{base}/api/v1/server-info"))
        .send()
        .unwrap()
        .json()
        .unwrap();
    let server_public = server_info["server_public_key"].as_str().unwrap();
    let policy_public = server_info["policy_public_key"].as_str().unwrap();
    let profile_path = temp.path().join("profile.json");
    let mut enroll_command = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    enroll_command
        .args(["enroll", "--base"])
        .arg(&base)
        .args([
            "--server-public-key",
            server_public,
            "--policy-public-key",
            policy_public,
            "--output",
        ])
        .arg(&profile_path)
        .env("RAYS_ENROLLMENT_TOKEN", &enrollment_token);
    clear_proxy_env(&mut enroll_command);
    let output = enroll_command.output().unwrap();
    assert!(
        output.status.success(),
        "enrollment CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&profile_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "enrollment profile must be written with private permissions"
        );
    }
    drop(enrollment_token);

    let (echo_address, echo_worker) = echo_server();
    let socks_address: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut client_process = start_client(&profile_path, socks_address);
    wait_tcp(socks_address);
    let (mut socks, reply) = socks_connect(socks_address, echo_address);
    assert_eq!(reply, 0, "valid registered key should connect");
    let payload = vec![0xA5; 1536];
    socks.write_all(&payload).unwrap();
    let mut echoed = vec![0; payload.len()];
    socks.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, payload);
    assert_eq!(
        read_used(&http, &base, &admin_token, &user_id),
        0,
        "reserved bytes must remain held until settlement"
    );
    drop(socks);
    client_process.stop();
    // Service-manager SIGTERM must drain the durable per-device credit ledger.
    server.stop_with_signal(libc::SIGTERM);
    server = start_server(&state_dir, address, &base);
    wait_http(&http, &format!("{base}/health"));
    let deadline = Instant::now() + Duration::from_secs(8);
    let expected = (payload.len() * 2) as u64;
    while Instant::now() < deadline && read_used(&http, &base, &admin_token, &user_id) == 0 {
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        read_used(&http, &base, &admin_token, &user_id),
        expected,
        "settlement should account uploaded and downloaded application bytes only"
    );

    let snapshot = temp.path().join("control-snapshot.db");
    let backup = Command::new(env!("CARGO_BIN_EXE_rays-connect"))
        .args(["backup", "--state-dir"])
        .arg(&state_dir)
        .arg("--output")
        .arg(&snapshot)
        .output()
        .unwrap();
    assert!(
        backup.status.success(),
        "live SQLite backup failed: {}",
        String::from_utf8_lossy(&backup.stderr)
    );
    let overwrite = Command::new(env!("CARGO_BIN_EXE_rays-connect"))
        .args(["backup", "--state-dir"])
        .arg(&state_dir)
        .arg("--output")
        .arg(&snapshot)
        .output()
        .unwrap();
    assert!(
        !overwrite.status.success(),
        "backup must preserve an existing snapshot"
    );

    let original: Value = serde_json::from_slice(&std::fs::read(&profile_path).unwrap()).unwrap();
    assert!(
        original["policy"]["checkpoint"]["version"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        original["policy"]["checkpoint"]["issued_at"]
            .as_i64()
            .unwrap()
            > 0
    );
    let mut mismatched = original.clone();
    mismatched["device_private_key"] = json!("01".repeat(32));
    let mismatch_profile = temp.path().join("mismatch.json");
    std::fs::write(&mismatch_profile, serde_json::to_vec(&mismatched).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mismatch_profile, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let mut bad_client = start_client(&mismatch_profile, socks_address);
    wait_tcp(socks_address);
    let (_bad_socket, bad_reply) = socks_connect(socks_address, echo_address);
    assert_ne!(
        bad_reply, 0,
        "unregistered device private key must fail the handshake"
    );
    bad_client.stop();

    let catalog_path = temp.path().join("servers.json");
    let mut catalog = json!({"version":1,"servers":[
        {"id":"unregistered","profile":mismatched},
        {"id":"registered","profile":original}
    ],"manual_server":null});
    std::fs::write(&catalog_path, serde_json::to_vec(&catalog).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&catalog_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut catalog_command = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    clear_proxy_env(&mut catalog_command);
    catalog_command
        .args(["client", "--catalog"])
        .arg(&catalog_path)
        .args(["--listen", &socks_address.to_string()]);
    let mut catalog_client = Process::spawn(catalog_command);
    wait_tcp(socks_address);
    let (mut catalog_socket, catalog_reply) = socks_connect(socks_address, echo_address);
    assert_eq!(
        catalog_reply, 0,
        "automatic catalog must select authenticated registered server"
    );
    catalog_socket.write_all(b"catalog traffic").unwrap();
    let mut catalog_echo = [0; 15];
    catalog_socket.read_exact(&mut catalog_echo).unwrap();
    assert_eq!(&catalog_echo, b"catalog traffic");
    drop(catalog_socket);
    catalog_client.stop();
    catalog["manual_server"] = json!("unregistered");
    std::fs::write(&catalog_path, serde_json::to_vec(&catalog).unwrap()).unwrap();
    let mut pinned = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    clear_proxy_env(&mut pinned);
    let denied = pinned
        .args(["client", "--catalog"])
        .arg(&catalog_path)
        .args(["--listen", &socks_address.to_string()])
        .output()
        .unwrap();
    assert!(
        !denied.status.success(),
        "manual server pin must not fall back to another catalog server"
    );

    let devices = admin(
        &http,
        &base,
        &admin_token,
        reqwest::Method::GET,
        "/api/v1/devices",
        None,
    );
    assert!(devices.status().is_success());
    let devices: Value = devices.json().unwrap();
    let device_id = devices.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revoke = admin(
        &http,
        &base,
        &admin_token,
        reqwest::Method::POST,
        &format!("/api/v1/devices/{device_id}/revoke"),
        None,
    );
    assert!(revoke.status().is_success());
    let mut revoked_command = Command::new(env!("CARGO_BIN_EXE_rays-connect"));
    clear_proxy_env(&mut revoked_command);
    let denied = revoked_command
        .args(["client", "--profile"])
        .arg(&profile_path)
        .args(["--listen", &socks_address.to_string()])
        .output()
        .unwrap();
    assert!(
        !denied.status.success(),
        "revoked device must not start a policy-managed proxy"
    );
    assert!(String::from_utf8_lossy(&denied.stderr).contains("401"));

    server.stop();
    drop(echo_worker);
}
