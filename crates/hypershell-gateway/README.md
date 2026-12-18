# Hypershell Gateway

`hypershell-gateway` is the in-process HTTP/HTTPS proxy and policy-enforcement
component used by Linux and Windows MXC. It provides:

- HTTP proxy and `CONNECT` handling;
- bounded ClientHello inspection for L4 CONNECT passthrough, or TLS termination with per-container certificate issuance;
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

## Job lifecycle

The controller translates the validated policy and registers a job before
launch. Linux routes sandbox traffic through a bridge and looks up the job
by the bridge connection's source port. Windows MXC shares one gateway AppContainer per controller. Each job has a dedicated
IPv4 loopback listener pinned by PSEC. The listener identifies
the policy to apply. A local host process that knows the port can also use it.
See [Windows acceptance](../../tests/windows/README.md#mxc-network-acceptance)
for the outstanding isolation checks.

The Rust facade keeps a Tokio handle so synchronous controllers can register
sockets and spawn accept loops outside a runtime context. Each listener admits
up to 16 concurrent connections, with a process-wide limit of 256. The
controller retains the job through execution, collects its audit events and
releases the listener and policy when the job ends. If MXC cannot confirm
container shutdown, the listener stays bound without a policy and returns
503. At 256 such listeners, the next unconfirmed shutdown retires the entire
gateway to prevent port reuse. A new gateway uses a fresh identity.

## Following a CONNECT request

1. Resolve the requested host and evaluate the destination and port against
   policy. Only approved addresses can reach the connector. A policy denial
   returns 403 and a DNS failure returns 502.
2. In passthrough mode, acknowledge the tunnel and inspect a bounded prefix.
   Hostname targets require a TLS ClientHello with matching visible SNI.
   The gateway rejects ECH extensions, including GREASE probes, on that
   initial hello. Use authorized termination to prevent HTTP domain fronting
   because passthrough cannot inspect encrypted Host or :authority values.
   Literal IP targets may carry opaque TCP. Once the tunnel is acknowledged, failures
   close the connection and appear in the audit.
3. For authorized termination, the Rust adapter generates a job CA and
   writes its public certificate after scratch creation. The client must
   trust that bundle for HTTP method and path rules to work over HTTPS.
   Passthrough skips CA generation and reports a null `ca_bundle`.

Run `cargo test -p hypershell-gateway --test managed_proxy --test e2e_full_chain`
for lifecycle and local TLS coverage. These tests do not require public DNS
or a Windows host.
