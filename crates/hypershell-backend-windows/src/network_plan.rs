//! Portable policy-to-MXC mapping. Only the controller selects ingress.
use hypershell_core::policy::v1::{Network, NetworkProxyBackend};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum LaunchNetwork {
    #[default]
    Offline,
    Host,
    Proxy {
        url: String,
        peer: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct NetworkPlan<'a> {
    pub egress: bool,
    pub ingress: bool,
    pub host_loopback: bool,
    pub proxy: Option<&'a str>,
    pub peer: Option<&'a str>,
}

pub fn plan(mode: &LaunchNetwork, ingress: bool) -> NetworkPlan<'_> {
    use LaunchNetwork::*;
    NetworkPlan {
        egress: matches!(mode, Host),
        ingress: ingress || matches!(mode, Host),
        host_loopback: matches!(mode, Host),
        peer: match mode {
            Proxy { peer, .. } => Some(peer),
            _ => None,
        },
        proxy: match mode {
            Proxy { url, .. } => Some(url),
            _ => None,
        },
    }
}

/// A proxy selection carries the policy needed to prepare it. Selection
/// itself does not access the environment, bind sockets or create a CA.
#[derive(Debug, PartialEq, Eq)]
pub enum NetworkMode<'a> {
    Host,
    Offline,
    Proxy(&'a Network),
}

pub fn select(policy: Option<&Network>) -> Result<NetworkMode<'_>, &'static str> {
    let Some(policy) = policy else {
        return Ok(NetworkMode::Host);
    };
    if policy.proxy_backend != NetworkProxyBackend::Rust || policy.unix_socket_clients != "deny" {
        return Err("MXC requires the Rust backend and denied Unix socket clients");
    }
    if policy.is_offline() {
        return Ok(NetworkMode::Offline);
    }
    if !policy.is_managed_allowlist() {
        return Err("MXC requires offline or a nonempty deny-by-default allowlist");
    }
    if !policy.allows_ingress() {
        return Err("MXC proxy requires explicit ingress allow");
    }
    Ok(NetworkMode::Proxy(policy))
}

pub fn validate_proxy_url(url: &str) -> Result<(), &'static str> {
    let valid = url.strip_prefix("http://127.0.0.1:").is_some_and(|port| {
        !port.starts_with('0')
            && port.bytes().all(|c| c.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    });
    if valid {
        Ok(())
    } else {
        Err("expected MXC proxy URL http://127.0.0.1:<nonzero port>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_core::policy::v1::PolicyDocumentV1;
    const PROXY: &str = include_str!("../../../profiles/windows/network-proxy.toml");

    #[test]
    fn selection_requires_a_supported_policy() {
        let parse = |src| PolicyDocumentV1::parse(src).unwrap().network;
        let host = parse(include_str!("../../../profiles/windows/network-host.toml"));
        let offline = parse(include_str!(
            "../../../profiles/windows/tool-execution.toml"
        ));
        assert_eq!(select(host.as_ref()), Ok(NetworkMode::Host));
        assert_eq!(select(offline.as_ref()), Ok(NetworkMode::Offline));
        let mut policy = parse(PROXY).unwrap();
        assert_eq!(select(Some(&policy)), Ok(NetworkMode::Proxy(&policy)));
        policy.ingress_default = "deny".into();
        assert!(select(Some(&policy)).is_err());
        policy.ingress_default = "allow".into();
        assert_eq!(select(Some(&policy)), Ok(NetworkMode::Proxy(&policy)));
        policy.egress.default = "deny".into();
        assert!(select(Some(&policy)).is_err());
        policy.egress.default = "allowlist".into();
        policy.egress.allow.clear();
        assert!(select(Some(&policy)).is_err());
        let mut policy = parse(PROXY).unwrap();
        policy.proxy_backend = NetworkProxyBackend::Mitmdump;
        assert!(select(Some(&policy)).is_err());
        policy.proxy_backend = NetworkProxyBackend::Rust;
        policy.unix_socket_clients = "allow".into();
        assert!(select(Some(&policy)).is_err());
    }

    #[test]
    fn only_controller_endpoints_are_valid() {
        for port in [1, 3128, 65535] {
            assert!(validate_proxy_url(&format!("http://127.0.0.1:{port}")).is_ok());
        }
        for url in [
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:+80",
            "http://127.0.0.1:080",
            "http://127.0.0.1:80/path",
            "http://127.0.0.1:80@host:80",
            "http://localhost:80",
            "http://127.0.0.2:80",
            "http://192.168.1.1:80",
            "http://[::1]:80",
            "https://127.0.0.1:80",
        ] {
            assert!(validate_proxy_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn launch_round_trip_preserves_each_network_plan() {
        let url = "http://127.0.0.1:1234";
        for (mode, egress, ingress, host_loopback, proxy, peer) in [
            (LaunchNetwork::default(), false, false, false, None, None),
            (LaunchNetwork::Host, true, true, true, None, None),
            (
                LaunchNetwork::Proxy {
                    url: url.into(),
                    peer: "test".into(),
                },
                false,
                false,
                false,
                Some(url),
                Some("test"),
            ),
        ] {
            let decoded = serde_json::from_slice(&serde_json::to_vec(&mode).unwrap()).unwrap();
            assert_eq!(mode, decoded);
            assert_eq!(
                plan(&decoded, true),
                NetworkPlan {
                    ingress: true,
                    ..plan(&decoded, false)
                }
            );
            assert_eq!(
                plan(&decoded, false),
                NetworkPlan {
                    egress,
                    ingress,
                    host_loopback,
                    proxy,
                    peer
                }
            );
        }
    }
}
