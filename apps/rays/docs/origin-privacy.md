# Local server egress privacy

The desktop server listens on loopback (`127.0.0.1:8765`). Its optional public HTTPS origin configures advertised/control URLs; it does not change the bind address.

By default, the server reaches destination hosts directly. Those hosts can observe the controller machine's public egress IP. The server settings panel states this before startup.

To route destinations through another Rays SOCKS client, set the optional egress gateway to a loopback socket such as `127.0.0.1:1080` on the same machine. The input accepts only a loopback IP literal and nonzero port. When configured, gateway connection failures are fail-closed and UDP is unavailable in this mode. No client is started automatically, and the app does not change host routes, firewall rules, or network settings. The gateway must already be running and reachable locally.

This loopback setting protects destination requests handled by the local server; it does not conceal the host from the configured control origin, public HTTPS provider, or network intermediaries used to reach those services.

The standalone CLI server also supports [multiple checked gateways](../../../docs/egress-gateway.md), expected-IP verification, tunneled DNS and an explicit UDP option. The desktop server's single-gateway setting retains the TCP-only defaults.
