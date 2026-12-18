use hypershell_gateway::managed_proxy::ManagedProxyJob;
use hypershell_policy::v1::PolicyDocumentV1;
use std::ffi::OsStr;

#[test]
fn synchronous_proxy_jobs_only_provision_ca_for_termination() {
    let profile = include_str!("../../../profiles/windows/network-proxy.toml");
    for tls in ["passthrough", "authorized_termination"] {
        let terminate = tls == "authorized_termination";
        let text = profile.replace("passthrough", tls);
        let text = if terminate {
            text.replace("l4", "l7")
        } else {
            text
        };
        let policy = PolicyDocumentV1::parse(&text).unwrap().network.unwrap();
        for dedicated in [false, true] {
            let id = format!("lifecycle-{tls}-{dedicated}");
            let job = if dedicated {
                ManagedProxyJob::prepare_dedicated(&policy, id, true)
            } else {
                ManagedProxyJob::prepare(&policy, id, true)
            }
            .unwrap();
            assert_eq!(job.report()["tls"], tls);
            assert_eq!(job.report()["ca_bundle"].is_null(), !terminate);
            let env = |name: &str| {
                job.env()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.as_os_str())
            };
            assert_eq!(env("HTTPS_PROXY"), Some(OsStr::new(&job.proxy_url())));
            for key in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"] {
                assert_eq!(env(key), job.ca_paths().map(|p| p.1).map(|p| p.as_os_str()));
            }
            #[cfg(windows)]
            assert_eq!(job.ca_bundle().is_some(), terminate);
            if terminate {
                #[cfg(unix)]
                assert!(job.ca_paths().map(|p| p.1).unwrap().is_file());
            } else {
                assert!(job.ca_paths().map(|p| p.1).is_none());
            }
        }
    }
}
