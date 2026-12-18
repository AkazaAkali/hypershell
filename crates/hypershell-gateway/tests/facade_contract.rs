//! lib 门面契约测试（容器端点模型 + proxy_init 校验）。

use std::sync::{Arc, Mutex};

use hypershell_gateway::error::{CaError, ConfigError};
use hypershell_gateway::facade::testing::{self, InstalledRuntime};
use hypershell_gateway::facade::RuntimeRegistry;
use hypershell_gateway::logging::{LogEvent, LogSink, LogSinkError};
use hypershell_gateway::model::{
    CaCert, FilterConfig, HostRule, HostType, Policy, RuleAction, RuleSet, TargetRule,
};
use hypershell_gateway::registry::Resolver;

/// fake 记录的委托调用（入参摘要）。
#[derive(Debug, Clone, PartialEq)]
enum Call {
    SetConfig(String),
    RemovePolicy(String),
    SetCa(String),
    RegisterBinaryResolver,
    RegisterLogSink,
}

/// fake 运行态（记录委托序列与配置状态）。
struct FakeRegistry {
    calls: Mutex<Vec<Call>>,
    config: Mutex<Option<(String, FilterConfig)>>,
    ca: Mutex<Option<String>>,
}

impl FakeRegistry {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            config: Mutex::new(None),
            ca: Mutex::new(None),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl RuntimeRegistry for FakeRegistry {
    fn set_container_config(
        &self,
        container_id: &str,
        fc: FilterConfig,
    ) -> Result<(), ConfigError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::SetConfig(container_id.to_string()));
        *self.config.lock().unwrap() = Some((container_id.to_string(), fc));
        Ok(())
    }

    fn remove_container_policy(&self, container_id: &str) -> Result<(), ConfigError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::RemovePolicy(container_id.to_string()));
        let mut config = self.config.lock().unwrap();
        match config.take() {
            Some((existing, _)) if existing == container_id => Ok(()),
            _ => Err(ConfigError::NotFound),
        }
    }

    fn set_container_ca(&self, container_id: &str, _ca: CaCert) -> Result<(), CaError> {
        self.calls
            .lock()
            .unwrap()
            .push(Call::SetCa(container_id.to_string()));
        *self.ca.lock().unwrap() = Some(container_id.to_string());
        Ok(())
    }

    fn remove_container_ca(&self, _container_id: &str) -> bool {
        self.ca.lock().unwrap().take().is_some()
    }

    fn register_binary_resolver(&self, _resolver: Resolver) {
        self.calls
            .lock()
            .unwrap()
            .push(Call::RegisterBinaryResolver);
    }

    fn register_log_sink(&self, _sink: LogSink) {
        self.calls.lock().unwrap().push(Call::RegisterLogSink);
    }
}

fn valid_fc(domain: &str) -> FilterConfig {
    FilterConfig {
        tls: Default::default(),
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "allow".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(domain.to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

/// path 多星的非法过滤配置。
fn invalid_fc() -> FilterConfig {
    FilterConfig {
        tls: Default::default(),
        default_policy: Policy::Deny,
        rule_list: vec![RuleSet {
            rule_id: None,
            name: "bad".to_string(),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some("a.com".to_string()),
                prio: 100,
            },
            targetrules: vec![TargetRule {
                method: "*".to_string(),
                path: "*v1*".to_string(),
                action: RuleAction::Allow,
            }],
            binaryrules: vec![],
            port: None,
        }],
    }
}

fn noop_sink() -> LogSink {
    Arc::new(|_event: &LogEvent| Ok::<(), LogSinkError>(()))
}

fn noop_resolver() -> Resolver {
    Arc::new(|_src, _dst, _proto| {
        Some(hypershell_gateway::model::ResolverOutput {
            container_id: "c-001".to_string(),
            binary_path: "/usr/bin/python3".to_string(),
        })
    })
}

fn ca() -> CaCert {
    CaCert {
        cert_pem: vec![0x30, 0x82],
        key_pem: vec![0x30, 0x82],
    }
}

// 完整初始化序列——set_container_config → set_container_ca
// → register_log_sink → register_binary_resolver，fake 收到对应委托。
#[test]
fn container_api_delegation() {
    let fake = FakeRegistry::new();
    let _rt: InstalledRuntime = testing::install(fake.clone());

    hypershell_gateway::set_container_config("c-001", valid_fc("api.example.com")).unwrap();
    hypershell_gateway::set_container_ca("c-001", ca()).unwrap();
    hypershell_gateway::register_log_sink(noop_sink());
    hypershell_gateway::register_binary_resolver(noop_resolver());

    assert_eq!(
        fake.calls(),
        vec![
            Call::SetConfig("c-001".to_string()),
            Call::SetCa("c-001".to_string()),
            Call::RegisterLogSink,
            Call::RegisterBinaryResolver,
        ],
        "委托序列与入参一致"
    );
    let (container, _fc) = fake.config.lock().unwrap().clone().unwrap();
    assert_eq!(container, "c-001");
}

// 门面参数校验——非法入参在门面拦截（不触达内部注册面）。
#[test]
fn facade_parameter_validation() {
    let fake = FakeRegistry::new();
    let _rt = testing::install(fake.clone());

    // container_id 空串 → Format。
    assert_eq!(
        hypershell_gateway::set_container_config("", valid_fc("a.com")),
        Err(ConfigError::Format)
    );
    // 结构非法 → Format（门面拦截）。
    assert_eq!(
        hypershell_gateway::set_container_config("c-001", invalid_fc()),
        Err(ConfigError::Format)
    );
    // 委托未发生。
    assert!(fake.calls().is_empty(), "facade 校验应先于委托");
}

// set 结构非法 → Err(Format)，旧配置保持（委托不发生）。
#[test]
fn set_invalid_structure_keeps_old() {
    let fake = FakeRegistry::new();
    // 预置旧配置（fake 直接置态）。
    *fake.config.lock().unwrap() = Some(("c-001".to_string(), valid_fc("old.com")));
    let _rt = testing::install(fake.clone());

    assert_eq!(
        hypershell_gateway::set_container_config("c-002", invalid_fc()),
        Err(ConfigError::Format)
    );
    // 委托未发生（无 SetConfig 调用）。
    assert!(fake.calls().is_empty());
    // 旧配置保持。
    let (container, fc) = fake.config.lock().unwrap().clone().unwrap();
    assert_eq!(container, "c-001");
    assert_eq!(fc.rule_list[0].host.context.as_deref(), Some("old.com"));
}

// remove 无该容器配置 → Err(NotFound)。
#[test]
fn remove_missing_container_policy() {
    let fake = FakeRegistry::new();
    let _rt = testing::install(fake.clone());

    assert_eq!(
        hypershell_gateway::remove_container_policy("c-none"),
        Err(ConfigError::NotFound)
    );
    // 已注册容器 remove 成功。
    hypershell_gateway::set_container_config("c-001", valid_fc("a.com")).unwrap();
    assert!(hypershell_gateway::remove_container_policy("c-001").is_ok());
    assert_eq!(
        hypershell_gateway::remove_container_policy("c-001"),
        Err(ConfigError::NotFound)
    );
}

// 惰性初始化时序——未显式初始化时首次调用 API 自动初始化生产
// 运行态（不 panic，委托成功——生产 Registry 路径）。
#[test]
fn lazy_initialization() {
    let _rt = testing::clear();
    // 首次调用：惰性初始化（生产 Registry）+ 委托成功。
    assert!(hypershell_gateway::set_container_config("c-001", valid_fc("a.com")).is_ok());
    assert!(hypershell_gateway::remove_container_policy("c-001").is_ok());
    assert_eq!(
        hypershell_gateway::remove_container_policy("c-001"),
        Err(ConfigError::NotFound)
    );
}

// Gateway initialization accepts an ephemeral forwarding port.
#[tokio::test]
async fn gateway_init_accepts_ephemeral_port() {
    use hypershell_gateway::model::ContainerEndpoint;
    use hypershell_gateway::GatewayConfig;
    use std::net::IpAddr;

    let cfg = GatewayConfig {
        forwarding: ContainerEndpoint {
            ip: "127.0.0.1".parse::<IpAddr>().unwrap(),
            port: 0,
        },
    };
    hypershell_gateway::gateway_init(&cfg).unwrap();
    assert_ne!(
        hypershell_gateway::forwarding_addr()
            .expect("ephemeral endpoint")
            .port(),
        0
    );
}
