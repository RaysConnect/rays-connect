#!/bin/bash
# Operator bootstrap: never receives a profile, token, device key or administrator password.
set -euo pipefail
if [[ $# -lt 4 || $# -gt 19 ]]; then
  echo 'Usage: macos-vpn-activate.sh HELPER_SOURCE EXPECTED_SHA256 DNS_IP INGRESS_IP [INGRESS_IP ...]' >&2
  exit 64
fi
helper_source=$1
expected_sha=$2
dns_ip=$3
ingress_ips=("${@:4}")
installed_helper=/Library/PrivilegedHelperTools/com.rays.connect.vpn
private_dir="$HOME/Library/Application Support/com.rays.connect/deployment"
preferences="$HOME/Library/Application Support/com.rays.connect/client-settings/preferences.json"
[[ $(/usr/bin/uname -s) == Darwin && $(/usr/bin/id -u) != 0 && -f "$helper_source" && ! -L "$helper_source" ]] || { echo 'Run this on macOS as the app user with a regular helper file.' >&2; exit 1; }
[[ "$expected_sha" =~ ^[a-f0-9]{64}$ ]] || { echo 'Invalid expected helper digest.' >&2; exit 1; }
[[ $(/usr/bin/shasum -a 256 "$helper_source" | /usr/bin/awk '{print $1}') == "$expected_sha" ]] || { echo 'Helper digest mismatch. No installation or activation performed.' >&2; exit 1; }
/usr/bin/python3 - "$preferences" "$dns_ip" "${ingress_ips[@]}" <<'PY'
import ipaddress,json,sys
from pathlib import Path
p=Path(sys.argv[1])
if p.is_symlink() or p.stat().st_size>131072:raise SystemExit('Unsafe client settings file.')
d=json.loads(p.read_text())
if d.get('mode')!='vpn' or d.get('routingRules',{}).get('bypass',[]):
    raise SystemExit('Select VPN mode in Rays Connect and remove direct routes before setup.')
for text in sys.argv[2:]:
    ip=ipaddress.ip_address(text)
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback:raise SystemExit('Resolver and ingress require unicast addresses.')
PY
# Verify real authenticated tunnel traffic before requesting administrator access.
/usr/bin/curl --fail --silent --show-error --max-time 20 --socks5-hostname 127.0.0.1:1080 https://example.com/ --output /dev/null
# Verify that the selected resolver answers DNS through that same SOCKS session.
/usr/bin/python3 - "$dns_ip" <<'PY'
import ipaddress,socket,struct,sys
s=socket.create_connection(('127.0.0.1',1080),timeout=10);s.settimeout(10)
def read(n):
    b=b''
    while len(b)<n:
        chunk=s.recv(n-len(b))
        if not chunk:raise SystemExit('SOCKS/DNS response ended early.')
        b+=chunk
    return b
s.sendall(b'\x05\x01\x00')
if read(2)!=b'\x05\x00':raise SystemExit('SOCKS authentication negotiation failed.')
ip=ipaddress.ip_address(sys.argv[1]);s.sendall(b'\x05\x01\x00'+(b'\x01' if ip.version==4 else b'\x04')+ip.packed+struct.pack('!H',53))
h=read(4)
if h[:3]!=b'\x05\x00\x00':raise SystemExit('Resolver TCP connection through tunnel failed.')
if h[3]==1:read(4)
elif h[3]==4:read(16)
elif h[3]==3:read(read(1)[0])
else:raise SystemExit('Malformed SOCKS response.')
read(2)
q=struct.pack('!HHHHHH',0x7263,0x0100,1,0,0,0)+b'\x07example\x03com\x00\x00\x01\x00\x01'
s.sendall(struct.pack('!H',len(q))+q);answer=read(struct.unpack('!H',read(2))[0]);s.close()
if len(answer)<12:raise SystemExit('Truncated DNS response.')
id,flags,questions,answers,_,_=struct.unpack('!HHHHHH',answer[:12])
if id!=0x7263 or not flags&0x8000 or flags&0xF or answers<1:raise SystemExit('Resolver DNS test through tunnel failed.')
print('Authenticated tunnel HTTPS and resolver DNS checks passed.')
PY
[[ -d /Library/PrivilegedHelperTools && ! -L /Library/PrivilegedHelperTools && ! -L "$installed_helper" ]] || { echo 'Unsafe helper installation path.' >&2; exit 1; }
/usr/bin/python3 - <<'PYROOT'
import os,stat
p='/Library/PrivilegedHelperTools'
s=os.lstat(p)
if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode & 0o022:
    raise SystemExit('Helper directory must be root-owned and not writable by other users.')
PYROOT
echo 'Administrator approval installs the verified helper and permits temporary VPN route/DNS changes.'
echo 'Enter your password only in this Terminal prompt. Stop VPN from Rays Connect before closing this window.'
/usr/bin/sudo /usr/bin/install -o root -g wheel -m 0755 "$helper_source" "$installed_helper"
[[ $(/usr/bin/shasum -a 256 "$installed_helper" | /usr/bin/awk '{print $1}') == "$expected_sha" ]] || { echo 'Installed helper digest mismatch.' >&2; exit 1; }
umask 077
/bin/mkdir -p "$private_dir"
"$installed_helper" plan --socks 127.0.0.1:1080 --dns "$dns_ip" --ingress-peer "${ingress_ips[@]}" --ipv6 true > "$private_dir/mac-vpn-plan.json"
plan_digest=$(/usr/bin/python3 - "$private_dir/mac-vpn-plan.json" <<'PY'
import json,re,sys
p=json.load(open(sys.argv[1]));digest=p['plan_sha256']
if not re.fullmatch('[a-f0-9]{64}',digest):raise SystemExit('Invalid route plan digest.')
print(digest)
PY
)
echo 'The helper will capture IPv4 and IPv6 defaults; pre-existing more-specific routes remain unchanged.'
echo "Read-only plan: $private_dir/mac-vpn-plan.json"
/usr/bin/sudo "$installed_helper" run --ui-pid "$$" --socks 127.0.0.1:1080 --dns "$dns_ip" --ingress-peer "${ingress_ips[@]}" --ipv6 true --approved-digest "$plan_digest" --ui-uid "$(/usr/bin/id -u)" --ui-gid "$(/usr/bin/id -g)"
