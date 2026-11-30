# ANDROID-002: server identity and route discovery

## Current client

`crates/yrl/src/client.rs` authenticates a pinned Gatekeeper X25519 key during the first Noise handshake and separately authenticates the pinned Executor key. `ClientOptions` accepts explicit TCP, optional UDP and optional relay addresses; every route gets a fresh authenticated handshake before RESUME. SPA is sent to an explicitly configured UDP endpoint. Android currently stores both pins and route parameters in an encrypted profile. The profile's display name is not a cryptographic identity.

`crates/yrl/src/relay.rs` derives a 128-bit rendezvous value from the Gatekeeper public key. It lets a client and server meet **at a configured relay address**. It does not resolve a public key to a relay address or to TCP/UDP/SPA endpoints. The full Gatekeeper key remains the authentication anchor; the short rendezvous value is not an alternate trust pin.

## Separate `yrl_link` work

`crates/yrl_link` is a separate workspace member, not a dependency of `crates/yrl` or `yrl_mobile`. It contains Hello packets with node IDs and advertised discovery endpoints, peer state, NAT classification, a port manager and relay experiments. Its `HashId` node address is generated randomly in `NodeIdentity::new`; its `NodeName` is derived from the Ed25519 signing public key. Neither value is currently a route directory for the Gatekeeper/Executor identities used by the installed YRL server. Treating the random `HashId`, a profile label or the relay rendezvous value as the server's authenticated ID would be misleading.

## Requirements for ID-only connection

The likely stable identifier for the current protocol is the full pinned Gatekeeper public key, with an explicit binding to the expected Executor key. An ID-only flow still needs an authenticated way to obtain current direct TCP/UDP, SPA and relay endpoints; freshness/expiry, replay protection, key rotation and revocation rules; a bootstrap route when no cached endpoint works; and tests under NAT and network changes. The resolver must supply **untrusted route candidates** that the existing Noise and Executor checks verify. No new mobile protocol or automatic pin replacement is justified by the current code.

Status: design analysis only. Android profiles continue to require a route address. No ID-only connection claim is made.
