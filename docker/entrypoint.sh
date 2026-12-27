#!/bin/sh
set -e

# Required for infera-tunnel: stop the kernel from answering ICMP pings with a copy
# of our request payload (breaks the tunnel). Needs privileged container.
if [ -w /proc/sys/net/ipv4/icmp_echo_ignore_all ]; then
  echo 1 > /proc/sys/net/ipv4/icmp_echo_ignore_all
  echo "infera: icmp_echo_ignore_all=$(cat /proc/sys/net/ipv4/icmp_echo_ignore_all)"
else
  echo "infera: WARN cannot write icmp_echo_ignore_all (optional if server uses ICMP echo reply)" >&2
fi

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
