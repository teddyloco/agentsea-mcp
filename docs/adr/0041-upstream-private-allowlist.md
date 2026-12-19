# ADR 0041: Exact private upstream allowlist

Status: accepted on 2026-12-19 by the owner-directed run that implemented it. The owner may revise
any decision below.

## Context

A public instance must reach one loopback service as an upstream (DeepSea Memory on
`127.0.0.1:18791`, its read-only tools approved by an administrator). The only private-network
switch, `UPSTREAM_ALLOW_PRIVATE_NETWORKS`, opens every loopback and private destination and is
refused unless `MCP_RESOURCE_URL` is loopback ([ADR 0003](0003-ssrf-safe-upstream-egress.md)), so
turning it on for a public instance would hand callers the whole private network.

## Decision

1. **`UPSTREAM_PRIVATE_ALLOWLIST` lists exact `IP:port` destinations** (`127.0.0.1:18791,[::1]:18791`).
   Each host is a loopback (`127.0.0.0/8`, `::1`) or RFC 1918 IP literal and the port is mandatory.
   Hostnames, wildcards, CIDR ranges, link-local and metadata (`169.254.0.0/16`, `fe80::/10`),
   unspecified, CGNAT, ULA, IPv4-mapped and public addresses fail startup; errors name the entry
   position. It works on any instance and leaves the `UPSTREAM_ALLOW_PRIVATE_NETWORKS` rule as it is.
2. **Only a literal URL matches.** The destination check opens a URL whose host is the listed IP
   literal and whose port (explicit or the scheme default) is the listed port. A hostname never
   matches, whatever it resolves to, so DNS rebinding cannot reach an entry. Another port, another
   private host, a redirect to either and plain `http` to a non-loopback entry stay refused; every
   redirect hop is checked again. `isAllowlistedAddress` also refuses any address outside loopback and
   private ranges, so a hand-built policy cannot open metadata either.
3. **Node enforces it on the socket.** The pinned egress connector checks the host and port of every
   connection it opens against the policy or an exact entry, so a redirect the fetch follows by itself
   cannot connect elsewhere. Workers refuse to start with the variable set: they cannot reach private
   hosts.
4. **Upstream traffic only.** The entries join the upstream destination policy (connection create and
   import, catalog and calls). Upstream OAuth narrows them to the upstream's own IP and port: every
   discovered URL (resource metadata, issuer, authorization, token, registration and revocation
   endpoints) and every token, refresh and revocation request may reach a listed destination only
   when it is the upstream's own, so a public upstream's metadata cannot point the gateway at a listed
   service, while a listed upstream can still run OAuth on its own origin. `publicOnly` removes them
   together with the opt-in for webhooks, artifact pulls, rerank and subscription providers and EMA
   IdP key sets; the OTLP collector policy and Shield never include them.

## Rejected alternatives

- **Allow `UPSTREAM_ALLOW_PRIVATE_NETWORKS` on public instances:** opens every private address.
- **Hostnames or CIDR entries:** a name reopens DNS rebinding, a range reopens neighbours.

## Consequences

- Anyone allowed to create a connection can reach a listed service; list only services meant to be
  reached through the gateway and keep their own authentication and tool approval on.
- A listed service behind `http` must be on loopback; an RFC 1918 entry needs https.
