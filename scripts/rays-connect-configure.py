#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a headless Rays Connect configuration and launch the server from it."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
from pathlib import Path
from urllib.parse import urlsplit


DEFAULT_CONFIG = Path.home() / ".config/rays-connect/server.json"
DEFAULT_STATE = Path.home() / ".local/state/rays-connect"
SERVER_OPTIONS = {
    "listen": "--listen",
    "state_dir": "--state-dir",
    "public_base": "--public-base",
    "cloudflare_config": "--cloudflare-config",
    "egress_socks": "--egress-socks",
    "egress_check_url": "--egress-check-url",
    "egress_expect_ip": "--egress-expect-ip",
}


def ask(label, default=""):
    hint = f" [{default}]" if default else ""
    return input(f"{label}{hint}: ").strip() or default


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = path.lstat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise ValueError(f"{path} must be a private directory (chmod 700)")


def private_file(path):
    mode = path.lstat().st_mode
    if not stat.S_ISREG(mode) or mode & 0o077:
        raise ValueError(f"{path} must be a private regular file (chmod 600)")
    return path


def write_private(path, content):
    with open(path, "x", encoding="utf-8", opener=_private_opener) as output:
        output.write(content)


def _private_opener(path, flags):
    return os.open(path, flags, 0o600)


def write_json(path, value):
    write_private(path, json.dumps(value, indent=2) + "\n")


def https_url(value, *, origin=False):
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or any(char.isspace() for char in value)
        or (origin and (parsed.path not in ("", "/") or parsed.query))
    ):
        raise ValueError("enter a valid HTTPS " + ("origin" if origin else "check URL"))
    # Accessing port also rejects malformed or out-of-range ports.
    if parsed.port == 0:
        raise ValueError("the HTTPS port must be between 1 and 65535")
    return value.rstrip("/") if origin else value


def loopback_socket(value):
    host, sep, port = value.rpartition(":")
    if not sep or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("enter a loopback socket such as 127.0.0.1:1081")
    address = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    if not address.is_loopback:
        raise ValueError("the SOCKS5 gateway must bind to loopback")
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def cloudflare_settings():
    hostname = ask("Public hostname, for example rays.example.com").lower()
    labels = hostname.split(".")
    if len(hostname) > 253 or len(labels) < 2 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("enter a valid hostname without https://, a port, or a path")
    account_id = ask("Cloudflare account ID")
    zone_id = ask("Cloudflare zone ID")
    if not all(re.fullmatch(r"[0-9a-fA-F]{32}", value) for value in (account_id, zone_id)):
        raise ValueError("Cloudflare account and zone IDs must each contain 32 hexadecimal characters")
    token_path = Path(ask("Path to your private Cloudflare API token file")).expanduser().absolute()
    private_directory(token_path.parent)
    private_file(token_path)
    binary = Path(ask("cloudflared executable", shutil.which("cloudflared") or "")).expanduser().absolute()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("install cloudflared and enter the path to its executable")
    worker = ask("Enable the workers.dev bridge? (yes/no)", "no").lower()
    if worker not in ("yes", "no", "y", "n"):
        raise ValueError("enter yes or no for the Worker bridge")
    return {
        "account_id": account_id,
        "zone_id": zone_id,
        "hostname": hostname,
        "api_token_file": str(token_path),
        "cloudflared_binary": str(binary),
        "worker_bridge": worker in ("yes", "y"),
    }


def configure(config_path):
    if config_path.exists() or config_path.is_symlink():
        raise FileExistsError(f"{config_path} already exists. Edit it or choose another --config path.")

    print("Rays Connect headless server setup")
    port = int(ask("Local HTTP port", "8765"))
    if not 1 <= port <= 65535:
        raise ValueError("the local HTTP port must be between 1 and 65535")
    state = Path(ask("Server state directory", str(DEFAULT_STATE))).expanduser().absolute()
    password_file = config_path.parent / "admin-password"
    if config_path == password_file:
        raise ValueError("choose a config filename other than admin-password")
    settings = {
        "listen": f"127.0.0.1:{port}",
        "state_dir": str(state),
        "admin_password_file": str(password_file),
    }

    print("1) Loopback only  2) Public HTTPS through an existing proxy or tunnel  3) Rays-managed Cloudflare")
    ingress = ask("Ingress option", "1")
    cloudflare = None
    if ingress == "2":
        settings["public_base"] = https_url(ask("Public HTTPS origin"), origin=True)
    elif ingress == "3":
        cloudflare = cloudflare_settings()
    elif ingress != "1":
        raise ValueError("choose ingress option 1, 2, or 3")

    gateway = ask("Loopback SOCKS5 gateway for multihop (Enter to skip)")
    if gateway:
        settings["egress_socks"] = loopback_socket(gateway)
        check = ask("HTTPS egress check URL (Enter to skip)")
        if check:
            settings["egress_check_url"] = https_url(check)
            expected_ip = ask("Expected exit IP (Enter to accept any valid check response)")
            if expected_ip:
                settings["egress_expect_ip"] = str(ipaddress.ip_address(expected_ip))

    private_directory(config_path.parent)
    private_directory(state)
    try:
        write_private(password_file, secrets.token_hex(32) + "\n")
    except FileExistsError:
        private_file(password_file)

    if cloudflare is not None:
        cloudflare_path = config_path.with_suffix(".cloudflare.json")
        try:
            write_json(cloudflare_path, cloudflare)
        except FileExistsError:
            if json.loads(private_file(cloudflare_path).read_text(encoding="utf-8")) != cloudflare:
                raise ValueError(f"{cloudflare_path} already exists with different settings")
        settings["cloudflare_config"] = str(cloudflare_path)

    write_json(config_path, settings)
    print(f"Config saved to {config_path}")
    print(f"Administrator password file: {password_file}")
    print("Start the server with the run command and the same --config path.")


def run(config_path, binary):
    settings = json.loads(private_file(config_path).read_text(encoding="utf-8"))
    required = {"listen", "state_dir", "admin_password_file"}
    if (
        not isinstance(settings, dict)
        or not required <= settings.keys()
        or settings.keys() - (SERVER_OPTIONS.keys() | {"admin_password_file"})
        or not all(isinstance(value, str) and value for value in settings.values())
    ):
        raise ValueError("invalid server configuration; check the fields generated by configure")

    password_file = private_file(Path(settings["admin_password_file"]).expanduser())
    password = password_file.read_text(encoding="utf-8").rstrip("\r\n")
    if "\n" in password or "\r" in password or "\0" in password or not 12 <= len(password.encode("utf-8")) <= 128:
        raise ValueError("admin-password must contain one password of 12 to 128 bytes")

    env = os.environ.copy()
    env["RAYS_ADMIN_PASSWORD"] = password
    env.pop("RAYS_PUBLIC_BASE", None)
    env.pop("RAYS_CLOUDFLARE_CONFIG", None)
    args = [binary, "server"]
    for field, option in SERVER_OPTIONS.items():
        if field in settings:
            args.append(f"{option}={settings[field]}")
    os.execvpe(binary, args, env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    setup = commands.add_parser("configure", help="build a new server configuration interactively")
    launch = commands.add_parser("run", help="run the server with a saved configuration")
    for command in (setup, launch):
        command.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="path to server.json")
    launch.add_argument("--binary", default="rays-connect", help="path to the CLI or its name on PATH")
    options = parser.parse_args()
    config_path = options.config.expanduser().absolute()
    try:
        if options.command == "configure":
            configure(config_path)
        else:
            run(config_path, options.binary)
    except (OSError, ValueError, EOFError) as error:
        parser.exit(1, f"Config error: {error or 'input ended before setup was complete'}\n")
    except KeyboardInterrupt:
        parser.exit(130, "\nSetup cancelled.\n")


if __name__ == "__main__":
    main()
