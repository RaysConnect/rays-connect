#!/usr/bin/env python3
"""Local CLI qualification of SOCKS5 UDP ASSOCIATE over the native QUIC carrier."""

import argparse
import base64
import json
import os
import pathlib
import secrets
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request


def free_port(sock_type=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, sock_type) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(base, path, method="GET", payload=None, bearer=None):
    body = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(
        base + path, data=body, headers=headers, method=method
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=5) as response:
        return response.status, json.loads(response.read())


def listener_pids(transport, port):
    command = ["lsof", "-nP", "-t", f"-i{transport}:{port}"]
    if transport == "TCP":
        command.append("-sTCP:LISTEN")
    return subprocess.check_output(command, text=True).split()


def wait_health(base, http_port, expected_pid, timeout=15):
    deadline = time.monotonic() + timeout
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    last_error = "no response yet"
    while time.monotonic() < deadline:
        try:
            req = urllib.request.Request(base + "/health")
            with opener.open(req, timeout=2) as response:
                if 200 <= response.status < 300:
                    actual_pids = listener_pids("TCP", http_port)
                    if actual_pids != [str(expected_pid)]:
                        raise RuntimeError(f"HTTP listener PID mismatch: {actual_pids}")
                    return
        except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
            last_error = str(error)
            time.sleep(0.05)
    raise RuntimeError(
        f"Rays health endpoint did not become ready on its owned port ({last_error})"
    )


def stop(process):
    if process is None or process.poll() is not None:
        return
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def recv_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        part = stream.recv(count - len(result))
        if not part:
            raise RuntimeError("SOCKS control connection closed")
        result.extend(part)
    return bytes(result)


def socks_udp_relay(address):
    control = socket.create_connection(address, timeout=5)
    control.settimeout(25)
    control.sendall(b"\x05\x01\x00")
    assert recv_exact(control, 2) == b"\x05\x00"
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = recv_exact(control, 4)
    assert reply[:3] == b"\x05\x00\x00", "SOCKS UDP ASSOCIATE was rejected"
    if reply[3] == 1:
        host = socket.inet_ntoa(recv_exact(control, 4))
    elif reply[3] == 4:
        host = socket.inet_ntop(socket.AF_INET6, recv_exact(control, 16))
    elif reply[3] == 3:
        host = recv_exact(control, recv_exact(control, 1)[0]).decode()
    else:
        raise RuntimeError("invalid SOCKS UDP relay address type")
    port = int.from_bytes(recv_exact(control, 2), "big")
    return control, (host, port)


def socks_tcp_echo(proxy, target, payload):
    stream = socket.create_connection(proxy, timeout=5)
    stream.settimeout(10)
    stream.sendall(b"\x05\x01\x00")
    assert recv_exact(stream, 2) == b"\x05\x00"
    stream.sendall(
        b"\x05\x01\x00\x01"
        + socket.inet_aton(target[0])
        + target[1].to_bytes(2, "big")
    )
    reply = recv_exact(stream, 10)
    assert reply[1] == 0, "TCP control echo over QUIC failed"
    stream.sendall(payload)
    assert recv_exact(stream, len(payload)) == payload
    stream.close()


def used_bytes(base, token, user_id):
    _, rows = request(base, "/api/v1/usage", bearer=token)
    row = next(item for item in rows if item["user_id"] == user_id)
    return row["used_bytes"], row.get("reserved_bytes", 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    default_binary = pathlib.Path(__file__).resolve().parents[3] / "target/release/rays-connect"
    parser.add_argument("--binary", type=pathlib.Path, default=default_binary)
    args = parser.parse_args()
    if not args.binary.is_file():
        parser.error("--binary must name an existing rays-connect executable")
    if not pathlib.Path("/usr/bin/openssl").exists() and not shutil_which("openssl"):
        parser.error("openssl is required")
    if not shutil_which("lsof"):
        parser.error("lsof is required to verify owned listeners")

    with tempfile.TemporaryDirectory(prefix="rays-quic-udp-qualification-") as temp:
        root = pathlib.Path(temp)
        state = root / "state"
        state.mkdir(mode=0o700)
        cert_pem, key_pem = root / "cert.pem", root / "key.pem"
        cert_der, key_der = root / "cert.der", root / "key.der"
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=localhost", "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1", "-addext",
                "basicConstraints=critical,CA:FALSE", "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment", "-addext",
                "extendedKeyUsage=serverAuth", "-keyout", str(key_pem), "-out",
                str(cert_pem),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "x509", "-in", str(cert_pem), "-outform", "DER", "-out", str(cert_der)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(key_pem), "-outform", "DER", "-out", str(key_der)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.chmod(key_der, 0o600)

        http_port, quic_port = free_port(), free_port(socket.SOCK_DGRAM)
        base = f"http://127.0.0.1:{http_port}"
        env = os.environ.copy()
        env["RAYS_ADMIN_PASSWORD"] = secrets.token_urlsafe(30)
        for name in list(env):
            if name.lower() in {"http_proxy", "https_proxy", "all_proxy"}:
                env.pop(name)
        server_args = [
            str(args.binary), "server", "--listen", f"127.0.0.1:{http_port}",
            "--quic-listen", f"127.0.0.1:{quic_port}", "--native-cert-der",
            str(cert_der), "--native-key-der", str(key_der), "--state-dir",
            str(state), "--public-base", base, "--allow-private-targets",
        ]
        server = subprocess.Popen(
            server_args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        client = None
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(("127.0.0.1", 0))
        echo.settimeout(0.2)
        stop_echo = threading.Event()

        def echo_loop():
            while not stop_echo.is_set():
                try:
                    data, peer = echo.recvfrom(8192)
                    echo.sendto(data, peer)
                except socket.timeout:
                    continue

        echo_worker = threading.Thread(target=echo_loop, daemon=True)
        echo_worker.start()
        try:
            wait_health(base, http_port, server.pid)
            assert listener_pids("UDP", quic_port) == [str(server.pid)], (
                "QUIC listener is not owned by the spawned Rays process"
            )
            _, login = request(
                base, "/api/v1/login", "POST", {"password": env["RAYS_ADMIN_PASSWORD"]}
            )
            admin = login["token"]
            _, user = request(
                base,
                "/api/v1/users",
                "POST",
                {"name": "QUIC UDP qualification", "quota_bytes": 1_000_000, "max_devices": 1, "expires_at": None},
                admin,
            )
            user_id = user["id"]
            _, enrollment = request(
                base,
                f"/api/v1/users/{user_id}/enrollment",
                "POST",
                {"ttl_seconds": 300},
                admin,
            )
            info = request(base, "/api/v1/server-info")[1]
            profile_path = root / "profile.json"
            enroll_env = env.copy()
            enroll_env["RAYS_ENROLLMENT_TOKEN"] = enrollment["token"]
            enrolled = subprocess.run(
                [
                    str(args.binary), "enroll", "--base", base,
                    "--server-public-key", info["server_public_key"], "--name",
                    "native QUIC UDP qualification", "--output", str(profile_path),
                ],
                env=enroll_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20,
            )
            assert enrolled.returncode == 0, "CLI enrollment failed"

            profile = json.loads(profile_path.read_text())
            profile["policy"] = None
            profile["endpoints"] = [
                {
                    "id": "local-quic",
                    "url": f"quic://localhost:{quic_port}",
                    "transport": "quic",
                    "certificate_der": base64.b64encode(cert_der.read_bytes()).decode(),
                }
            ]
            profile["manual_endpoint"] = "local-quic"
            profile_path.write_text(json.dumps(profile))
            os.chmod(profile_path, 0o600)

            socks_port = free_port()
            client = subprocess.Popen(
                [str(args.binary), "client", "--profile", str(profile_path), "--listen", f"127.0.0.1:{socks_port}"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if client.poll() is not None:
                    raise RuntimeError("client exited before SOCKS startup")
                try:
                    with socket.create_connection(("127.0.0.1", socks_port), timeout=0.15):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("SOCKS listener did not start")

            assert listener_pids("TCP", socks_port) == [str(client.pid)], (
                "SOCKS listener is not owned by the spawned Rays client"
            )

            tcp_target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_target.bind(("127.0.0.1", 0))
            tcp_target.listen(1)
            tcp_payload = b"QUIC-control"

            def tcp_echo_once():
                connection, _ = tcp_target.accept()
                with connection:
                    connection.settimeout(5)
                    connection.sendall(recv_exact(connection, len(tcp_payload)))

            tcp_worker = threading.Thread(target=tcp_echo_once, daemon=True)
            tcp_worker.start()
            socks_tcp_echo(
                ("127.0.0.1", socks_port), tcp_target.getsockname(), tcp_payload
            )
            tcp_target.close()
            tcp_worker.join(timeout=1)

            control, relay = socks_udp_relay(("127.0.0.1", socks_port))
            payload = bytes((index * 37 + 19) % 256 for index in range(4096))
            target_host, target_port = echo.getsockname()
            datagram = (
                b"\x00\x00\x00\x01"
                + socket.inet_aton(target_host)
                + target_port.to_bytes(2, "big")
                + payload
            )
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(15)
                udp.sendto(datagram, relay)
                response, _ = udp.recvfrom(8192)
            assert response[:4] == b"\x00\x00\x00\x01", "invalid SOCKS UDP response"
            assert response[10:] == payload and len(response[10:]) == len(payload), (
                "QUIC SOCKS UDP echo did not exactly match the 4096-byte payload"
            )
            control.close()
            stop(client)
            client = None
            stop(server)
            server = subprocess.Popen(
                server_args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            wait_health(base, http_port, server.pid)
            assert listener_pids("UDP", quic_port) == [str(server.pid)]
            used, reserved = used_bytes(base, admin, user_id)
            expected = (len(payload) + len(tcp_payload)) * 2
            assert used == expected and reserved == 0, (
                "durable usage did not match successful TCP+UDP echo traffic"
            )
            print(
                json.dumps(
                    {
                        "result": "pass",
                        "carrier": "native_quic",
                        "socks_mode": "udp_associate",
                        "udp_payload_bytes_each_direction": len(payload),
                        "tcp_control_bytes_each_direction": len(tcp_payload),
                        "durable_usage_bytes": used,
                        "reserved_bytes": reserved,
                        "target_scope": "localhost-only",
                    }
                )
            )
        finally:
            stop(client)
            stop(server)
            stop_echo.set()
            echo.close()
            echo_worker.join(timeout=1)


def shutil_which(name):
    from shutil import which

    return which(name)


if __name__ == "__main__":
    main()
