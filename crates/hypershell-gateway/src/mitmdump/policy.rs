use hypershell_policy::v1::Network;
use serde_json::{json, Value};
use std::{fmt, io};

#[derive(Debug)]
pub enum PolicyError {
    Unsupported(&'static str),
    Startup(String),
    Io(io::Error),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(message) => formatter.write_str(message),
            Self::Startup(message) => formatter.write_str(message),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<io::Error> for PolicyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) fn policy_json(
    network: &Network,
    record_allowed: bool,
    container_id: &str,
) -> Result<Value, PolicyError> {
    if network.ingress_default != "deny" {
        return Err(PolicyError::Unsupported(
            "managed proxy network requires ingress_default = deny",
        ));
    }
    if network.tls.mode != "authorized_termination" {
        return Err(PolicyError::Unsupported(
            "managed proxy network requires TLS authorized_termination",
        ));
    }
    if network.egress.allow.is_empty() {
        return Err(PolicyError::Unsupported(
            "managed proxy network requires at least one egress rule",
        ));
    }

    let mut rules = Vec::new();
    for egress in &network.egress.allow {
        if egress.inspection != "l7" {
            return Err(PolicyError::Unsupported(
                "managed proxy network requires l7 inspection; l4 TLS passthrough is not supported",
            ));
        }
        if egress.protocols.is_empty() || egress.protocols.iter().any(|protocol| protocol != "tcp")
        {
            return Err(PolicyError::Unsupported(
                "managed proxy network can enforce only TCP egress rules",
            ));
        }
        if egress.enforcement != "host" {
            return Err(PolicyError::Unsupported(
                "managed proxy network only enforces host egress rules",
            ));
        }
        let http: Vec<Value> = network
            .http
            .rules
            .iter()
            .filter(|rule| rule.endpoint == egress.id)
            .map(|rule| {
                json!({
                    "id": rule.id,
                    "methods": rule.methods,
                    "paths": rule.paths,
                    "action": rule.action,
                })
            })
            .collect();
        rules.push(json!({
            "id": egress.id,
            "hosts": egress.hosts,
            "cidrs": egress.cidrs,
            "ports": egress.ports,
            "action": "allow",
            "http": http,
        }));
    }

    Ok(json!({
        "container_id": container_id,
        "default": "deny",
        "record_allowed": record_allowed,
        "allow_private_destinations": network.allow_private_destinations,
        "block_cloud_metadata": network.block_cloud_metadata,
        "rules": rules,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypershell_policy::v1::PolicyDocumentV1;

    const PROFILE: &str = include_str!("../../../../tests/linux-network-proxy-local.toml");

    #[test]
    fn translates_network_allowlist_and_http_rules() {
        let document = PolicyDocumentV1::parse(PROFILE).unwrap();
        let policy =
            policy_json(document.network.as_ref().unwrap(), false, "unit-container").unwrap();
        assert_eq!(policy["container_id"], "unit-container");
        assert_eq!(policy["default"], "deny");
        assert_eq!(policy["record_allowed"], false);
        assert_eq!(policy["allow_private_destinations"], true);
        assert_eq!(policy["block_cloud_metadata"], true);
        let rules = policy["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        let local = rules
            .iter()
            .find(|rule| rule["id"] == "local-http")
            .unwrap();
        assert_eq!(local["ports"], json!([19080]));
        assert_eq!(local["cidrs"], json!(["127.0.0.1/32"]));
        let http = local["http"].as_array().unwrap();
        assert_eq!(http.len(), 4);
        assert_eq!(http[0]["methods"], json!(["GET"]));
        assert_eq!(http[0]["paths"], json!(["/public"]));
        assert_eq!(http[0]["action"], "allow");
        assert_eq!(http[1]["action"], "deny");
    }

    #[test]
    fn rejects_policy_modes_the_backend_cannot_enforce() {
        let document = PolicyDocumentV1::parse(PROFILE).unwrap();
        let valid = document.network.unwrap();

        let mut udp = valid.clone();
        udp.egress.allow[0].protocols = vec!["udp".into()];
        assert!(matches!(
            policy_json(&udp, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));

        let mut dpu = valid.clone();
        dpu.egress.allow[0].enforcement = "dpu".into();
        assert!(matches!(
            policy_json(&dpu, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));

        let mut l4 = valid.clone();
        l4.egress.allow[0].inspection = "l4".into();
        assert!(matches!(
            policy_json(&l4, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));

        let mut passthrough = valid.clone();
        passthrough.tls.mode = "passthrough".into();
        assert!(matches!(
            policy_json(&passthrough, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));

        let mut unspecified = valid.clone();
        unspecified.egress.allow[0].protocols.clear();
        assert!(matches!(
            policy_json(&unspecified, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));

        let mut empty = valid;
        empty.egress.allow.clear();
        assert!(matches!(
            policy_json(&empty, false, "test"),
            Err(PolicyError::Unsupported(_))
        ));
    }
}
