# Testing and selecting transports

A server profile supplies the allowed endpoints, server identity and device credentials. A signed profile must first pass signature, identity, freshness and rollback checks. The test only contacts those approved endpoints. It never enumerates ports. A server catalog first selects an independently pinned server, as described in [catalog selection](catalog.md).

## Use the desktop client

Import a `.rays` or JSON profile with **Choose file**. Only its filename is shown before import. Disconnect the current proxy or VPN, then select **Test all transports** in the profile card. This explicitly includes alternatives to a manual pin. The default test checks the authenticated server. It sends no external speed-test request.

**Include download speeds** adds one 1 MiB request per passing endpoint to `speed.cloudflare.com`. This site sees the exit IP. The test can be cancelled. **Use recommended** pins the displayed choice. The existing transport picker also allows a particular endpoint or automatic mode. A manual pin disables switching to other transports. The desktop saves imported profiles in its own private storage. Changing a desktop selection does not modify the source file.

## Use the CLI

```sh
rays-connect protocols
rays-connect probe --profile device.rays --all --samples 5 --table
rays-connect probe --profile device.rays --all --samples 5 \
  --check-url https://check.example.net/ip --expect-exit-ip "$EXPECTED_IP" \
  --download-url 'https://speed.cloudflare.com/__down?bytes=1048576' \
  --download-bytes 1048576 --timeout-ms 12000 --table
```

Replace the example check host and expected public IP. The IP service must return only the IP address with optional surrounding whitespace. HTTPS verification, a 4 KiB response bound, proxy DNS and disabled redirects apply. The optional speed URL must return HTTP 200 and exactly 64 KiB to 4 MiB as requested. Downloads use separate authenticated sessions, run serially after latency checks, and discard blocks as they arrive. Goodput includes a fresh target connection and HTTPS setup. An incomplete, oversized, redirected or otherwise failed transfer is ineligible.

| Purpose | Probe arguments |
| --- | --- |
| Test the profile as configured, respecting a pin | No selection arguments |
| Survey every approved endpoint, keeping the existing choice | `--all` |
| Save the recommended endpoint after verification | `--all --apply` |
| Save one tested ID if it passes | `--select ENDPOINT_ID` |
| Remove a manual pin after finding a working route | `--auto` |

Add the same check and speed arguments to any selection command to enforce those checks. Selection arguments are mutually exclusive. A failed selection leaves the file unchanged. Report-only surveys may persist a verified signed-policy checkpoint. The CLI also checks for a concurrent file change before saving. A selection applies on the next client start. Keep the profile in a private directory. Never publish its contents.

Authenticated ping samples do not dial a target. Explicit HTTPS checks and downloads open normal target flows and count toward usage. If a checked server has lost every exit, even the ping samples will fail until egress is qualified again.

Without `--table`, output is JSON with an endpoint ID, transport, cold setup time, successful and requested sample counts, median and nearest-rank p95, optional exit and download times, Mbps, and a failure class per row. With at most eight samples p95 is the slowest reply. The ID is operator-assigned and should contain no secret. URLs, IP results, keys, certificates, tokens and raw network errors are excluded. The process returns a nonzero exit code if no requested choice qualifies.

## Selection rules

- An explicit survey runs up to four cold negotiations concurrently. Each uses the actual carrier, device authentication and a Rays probe. Then 1–8 timed probes exercise the selected session. The default is three. Each operation has a 100–20,000 ms budget, default 8,000 ms. Any missed reply, failed requested exit check or failed requested download excludes that row.
- Reachable streaming transports rank ahead of request polling. Within a group the score adds the median, half the difference between p95 and the median, optional HTTPS exit time and optional transfer time. Lower scores win. Cold setup time breaks ties, followed by profile order. A latency-only recommendation is specific to the current path.
- Normal automatic operation skips the external speed test. It starts with four streaming attempts, adds groups every 250 ms while silent, and lets polling join after 1.25 seconds of silence or immediately after all streaming attempts fail. The profile cap is 16. The client gathers close contenders for 250 ms after the first success. It sends no application requests during that race.
- The client reuses authenticated carriers, gives another warm route a chance after two seconds of stalled setup and defers the stalled route for ten seconds. Ordinary automatic checks run on a 30-second cadence. A working streaming carrier can defer cold tests up to 15 minutes. A warm polling fallback rechecks streaming after five minutes. With no passing route the listener reports recovery and retries qualification after three seconds. A small improvement, within 15% or 10 ms, leaves the current choice in place.
- A server configured with [checked egress](egress-gateway.md) withholds a successful probe when no gateway qualifies. A probe alone cannot verify a particular application destination. Use the explicit HTTPS and IP check to measure that path. Automatic fallback never changes a pinned server identity.

## Repeat a comparison

Start two independently configured local SOCKS listeners. Use a known IPv4 exit shared by both routes. The optional bulk tests download 1 MiB per round per route and another 4 MiB every other round. Ten rounds transfer 60 MiB of test bodies across both routes, plus small requests and protocol overhead.

```sh
python3 scripts/compare-routes.py --candidate 127.0.0.1:10819 \
  --baseline 127.0.0.1:10820 --expect-exit-ip "$EXPECTED_IP" \
  --rounds 10 --udp --bulk > comparison.json
```

This opt-in script requires Python 3 and curl. It alternates request order, checks the exit using api.ipify.org before other requests in a round, and aborts on a mismatch. Small HTTPS samples include that check, example.com and Google's generate_204 endpoint. The script also records four-request batches, Cloudflare downloads if enabled, and DNS replies for example.com from 1.1.1.1 if UDP is enabled. The DNS summary separates association time, time to the first reply including association, and the next two replies on the existing association. It reports successful distributions and failure counts separately. See [the builder measurements](transport-multihop-audit-2026-12-26.md) for scope and limits.
