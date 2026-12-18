# Hypershell Gateway

`hypershell-gateway` is the in-process HTTP/HTTPS proxy and policy-enforcement
component used by the Linux network-policy backend. It provides:

- HTTP proxy and `CONNECT` handling;
- TLS termination and per-container certificate issuance;
- host, IP, port, HTTP method/path policy evaluation;
- request forwarding, DNS pinning and request normalization;
- structured audit delivery.

## Layout

```text
src/
  proxy/             HTTP/HTTPS proxy, policy engine, TLS MITM and forwarding
  adapter/           Hypershell policy translation and task registration
  audit.rs           Task audit capture and gateway scenario metadata
  ca_bundle.rs       Managed-proxy public CA and trust-bundle files
  managed_proxy.rs   Unified managed-proxy lifecycle and job contract
  mitmdump/          Standard mitmdump backend adapter
  lib.rs             Public crate entry point
```

The adapter translates Hypershell policy v1, prepares per-job CA material,
associates bridge connections with a job, and manages gateway state lifetime.
