//! Static per-job TCP permissions compiled from the selected profile.
use super::*;
use hypershell_core::policy::v1::{parse_legacy_ipv4_target, Network};
use std::{
    ffi::OsStr,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    ptr::null_mut,
};
use windows_sys::core::GUID;

const LOOPBACK: u32 = u32::from_be_bytes(Ipv4Addr::LOCALHOST.octets());

pub(crate) struct ServiceIngress(GUID);

impl RetainedFenceKeys {
    pub(crate) fn service_ingress(&self) -> ServiceIngress {
        ServiceIngress(self.sublayer)
    }
}

impl ServiceIngress {
    /// Apply loopback ingress and the selected L4 egress rules before launch.
    pub(crate) fn open_static(
        &self,
        image: &Path,
        logon: &str,
        network: &Network,
    ) -> io::Result<Option<DirectFence>> {
        if !network.allows_ingress() && network.egress.allow.is_empty() {
            return Ok(None);
        }
        let parts = logon
            .strip_prefix("S-1-5-5-")
            .and_then(|id| id.split_once('-'));
        if !parts.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(io::Error::other("invalid Legacy job logon SID"));
        }
        let (_descriptor, mut user) = user_descriptor(logon)?;
        let mut app = null_mut();
        status(
            unsafe { FwpmGetAppIdFromFileName0(wide(image.as_os_str()).as_ptr(), &mut app) },
            "FwpmGetAppIdFromFileName0",
        )?;
        let _app = WfpResult(app.cast());
        if app.is_null() {
            return Err(io::Error::other("missing Legacy application ID"));
        }
        let session = open_engine(true)?;
        if network.allows_ingress() {
            add_permit(&session, self.0, app, &mut user, Permit::LoopbackIngress)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for rule in &network.egress.allow {
            if !rule.is_legacy_l4_tcp() {
                return Err(io::Error::other(
                    "Legacy egress rule is outside the L4 TCP contract",
                ));
            }
            let mut addresses = Vec::new();
            for host in &rule.hosts {
                addresses.extend(resolve_ipv4(host)?);
            }
            for cidr in &rule.cidrs {
                let address = parse_legacy_ipv4_target(cidr)
                    .ok_or_else(|| io::Error::other("invalid Legacy egress IPv4 address"))?;
                addresses.push(u32::from(address));
            }
            if addresses.is_empty() {
                return Err(io::Error::other(
                    "Legacy egress rule resolved to no IPv4 address",
                ));
            }
            for address in addresses {
                for &port in &rule.ports {
                    if seen.insert((address, port)) {
                        add_permit(
                            &session,
                            self.0,
                            app,
                            &mut user,
                            Permit::Egress(address, port),
                        )?;
                    }
                }
            }
        }
        Ok(Some(session))
    }
}

enum Permit {
    LoopbackIngress,
    Egress(u32, u16),
}

fn permit_conditions(
    app: *mut FWP_BYTE_BLOB,
    user: &mut FWP_BYTE_BLOB,
    permit: Permit,
) -> (GUID, [FWPM_FILTER_CONDITION0; 5], &'static str) {
    let eq = |field, kind, value| FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    };
    type Value = FWP_CONDITION_VALUE0_0;
    // Both directions require the entry image, the job logon and TCP.
    // Inbound matches both addresses and intentionally has no port condition.
    let address = |field, addr| eq(field, FWP_UINT32, Value { uint32: addr });
    let (layer, remote, extra, label) = match permit {
        Permit::LoopbackIngress => (
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            LOOPBACK,
            address(FWPM_CONDITION_IP_LOCAL_ADDRESS, LOOPBACK),
            "HyperShell Legacy loopback ingress",
        ),
        Permit::Egress(addr, port) => (
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            addr,
            eq(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                Value { uint16: port },
            ),
            "HyperShell Legacy static egress",
        ),
    };
    let conditions = [
        eq(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            Value { byteBlob: app },
        ),
        eq(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_SECURITY_DESCRIPTOR_TYPE,
            Value { sd: user },
        ),
        eq(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: 6 }),
        address(FWPM_CONDITION_IP_REMOTE_ADDRESS, remote),
        extra,
    ];
    (layer, conditions, label)
}

fn add_permit(
    session: &DirectFence,
    sublayer: GUID,
    app: *mut FWP_BYTE_BLOB,
    user: &mut FWP_BYTE_BLOB,
    permit: Permit,
) -> io::Result<()> {
    let (layer, mut conditions, label) = permit_conditions(app, user, permit);
    let mut name = wide(OsStr::new(label));
    let mut filter = FWPM_FILTER0 {
        layerKey: layer,
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: 15 },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        ..Default::default()
    };
    filter.displayData.name = name.as_mut_ptr();
    filter.action.r#type = FWP_ACTION_PERMIT;
    status(
        unsafe { FwpmFilterAdd0(session.0, &filter, null_mut(), null_mut()) },
        label,
    )
}

fn resolve_ipv4(host: &str) -> io::Result<Vec<u32>> {
    if let Some(address) = parse_legacy_ipv4_target(host) {
        return Ok(vec![u32::from(address)]);
    }
    let endpoints: Vec<_> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| io::Error::other("unresolved Legacy egress host"))?
        .filter_map(|endpoint| match endpoint {
            SocketAddr::V4(addr) if !addr.ip().is_unspecified() => Some(u32::from(*addr.ip())),
            _ => None,
        })
        .collect();
    if endpoints.is_empty() {
        return Err(io::Error::other("Legacy egress host has no IPv4 address"));
    }
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(guid: GUID) -> (u32, u16, u16, [u8; 8]) {
        (guid.data1, guid.data2, guid.data3, guid.data4)
    }

    #[test]
    fn loopback_tcp_has_no_port_condition_and_egress_keeps_its_port() {
        let mut user = FWP_BYTE_BLOB::default();
        let (layer, conditions, _) =
            permit_conditions(null_mut(), &mut user, Permit::LoopbackIngress);
        assert_eq!(key(layer), key(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4));
        assert_eq!(
            conditions.map(|c| key(c.fieldKey)),
            [
                FWPM_CONDITION_ALE_APP_ID,
                FWPM_CONDITION_ALE_USER_ID,
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
            ]
            .map(key)
        );
        let (layer, out, _) =
            permit_conditions(null_mut(), &mut user, Permit::Egress(LOOPBACK, 443));
        assert_eq!(key(layer), key(FWPM_LAYER_ALE_AUTH_CONNECT_V4));
        assert_eq!(key(out[4].fieldKey), key(FWPM_CONDITION_IP_REMOTE_PORT));
        // SAFETY: permit_conditions initializes these union fields with the indicated types.
        unsafe {
            assert_eq!(conditions[2].conditionValue.Anonymous.uint8, 6);
            assert_eq!(conditions[3].conditionValue.Anonymous.uint32, LOOPBACK);
            assert_eq!(conditions[4].conditionValue.Anonymous.uint32, LOOPBACK);
            assert_eq!(out[4].conditionValue.Anonymous.uint16, 443);
        }
    }

    #[test]
    fn resolution_returns_only_ipv4_addresses_in_wfp_order() {
        assert_eq!(resolve_ipv4("127.0.0.1").unwrap(), [LOOPBACK]);
        assert_eq!(resolve_ipv4("203.0.113.10").unwrap(), [0xcb00_710a]);
        assert!(resolve_ipv4("::1").is_err());
    }
}
