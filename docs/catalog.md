# Multi-server catalog

A catalog stores several independent `Profile` records so each exit keeps its own Noise identity, device credentials, endpoint ingress secrets, and signed-policy checkpoint. The catalog itself has a version and can optionally pin one server ID:

```json
{
  "version": 1,
  "servers": [
    { "id": "west", "profile": { "...": "a normal version-1 profile" } },
    { "id": "east", "profile": { "...": "another normal version-1 profile" } }
  ],
  "manual_server": null
}
```

The actual profile object uses the same schema as a standalone profile. Catalog parsing rejects unknown fields, catalog versions other than 1, zero or more than 16 servers, duplicate or invalid IDs, invalid profiles, and an unknown manual server ID. Parsing is bounded to 1 MiB. Debug output lists server IDs while redacting the embedded profiles and their credentials.

With no manual pin, `Catalog::choose_server` refreshes each profile's signed policy, where configured, and performs a real authenticated Noise `Probe`/`Pong` against that profile's selected endpoints. It runs at most four catalog probes at once, with a 15-second bound per server, and returns the reachable profile with the shortest authenticated latency. If every probe fails, selection returns an error; a configured catalog never reports synthetic success.

When `manual_server` is set, only that server is probed. Its profile's own `manual_endpoint` selects the transport. If the pinned server or transport is unavailable, selection fails and does not silently move traffic to a different exit. `ServerSelection` contains the selected ID, refreshed profile, and measured latency so the caller can persist any accepted policy checkpoint with that server's profile.

The catalog integration tests run against local `Server` instances. They cover successful authenticated selection, an unreachable profile, a wrong Noise pin, strict manual selection, duplicate and unknown fields, and secret-redacting debug output.

## Transport testing within a server

Use the [transport survey](transport-selection.md) with a single profile to compare its approved carriers, optionally checking the real exit IP. A survey can override the endpoint filter for that test only. Automatic server selection respects the profile pin. A running client never migrates retained TCP streams to an unrelated server.

## CLI source selection

The client command requires exactly one source: `rays-connect client --catalog PATH` or `rays-connect client --profile PATH`. The flags conflict, and neither is an implicit default. Catalog mode probes and selects before starting the SOCKS listener; after a verified policy update, it atomically persists the updated profile checkpoint in the selected catalog entry. A failed manual probe exits before starting the listener or replacing the catalog file. An already-running client is not silently moved to another exit: its existing flows stay on that exit until the user reconnects. The native app stops its proxy explicitly when the user changes servers.
