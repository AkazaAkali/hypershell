//! 规则求值引擎：按规则集链式求值。
//!
//! 纯函数决策，无状态、无 I/O、不缓存。**前置条件**：`rule_list` 已按
//! `host.prio` **降序**、各规则集内 targetrules/binaryrules 已按 action
//! rank（deny>alert>allow）排序——由 [`crate::registry::Registry::
//! set_container_config`] 存储时归一化（单一保证点）。
//!
//! 求值算法（链式——首个**规则**命中即决策）：
//! ```text
//! for rs in rule_list（prio 降序）:
//!     host 不匹配 → continue 下一规则集
//!     for br in rs.binaryrules:            // deny/alert 即决策；allow 透传
//!         deny  → (Deny,  blacklist_match)
//!         alert → (Allow, blacklist_match, alert=true)
//!     for tr in rs.targetrules:            // 首中即决策
//!         deny  → (Deny,  blacklist_match)
//!         alert → (Allow, blacklist_match, alert=true)
//!         allow → (Allow, whitelist_match)
//!     （规则集内无命中 → 继续下一规则集）
//! 全部未命中 → default_policy（Alert → 放行 + alert=true）
//! ```
//!
//! host 匹配：`type=ip` → addr（精确/CIDR）对 DNS 预解析 target_ips
//! **任一命中**（deny 保守）；`type=host` → context 单星 glob 对请求域名
//!（大小写不敏感）。`port` 为可选精确目标端口。
//!
//! binary 匹配：path 单星 glob 对 resolver 的 binary_path；`None`（未
//! 解析）不命中——含 binaryrules 的配置由服务层前置收敛
//! binary_not_found（`has_binary_condition`），不以 None 进入求值。

use crate::filter::matcher::{
    star_glob_match, DimensionMatcher, DomainMatcher, IpMatcher, MethodMatcher, RequestMeta,
    UriMatcher,
};
use crate::model::{Action, Decision, FilterConfig, HostType, Policy, Reason, RuleAction, RuleSet};

/// 静态匹配器组（无状态 unit struct，进程内共享）。
static DOMAIN: DomainMatcher = DomainMatcher;
static METHOD: MethodMatcher = MethodMatcher;
static URI: UriMatcher = UriMatcher;
static TARGET_IP: IpMatcher = IpMatcher;

/// 规则求值，返回 [`Decision`]。
///
/// `group_id` 不参与匹配；`url_path` 可含 query（uri 匹配器
/// 内部剥离）；`target_ips` 为 DNS 预解析结果（仅 host.type=ip 规则集
/// 消费）；`target_port` 与规则集可选端口精确匹配。
#[allow(clippy::too_many_arguments)]
pub fn evaluate(
    group_id: &str,
    domain: &str,
    method: &str,
    url_path: &str,
    binary_path: Option<&str>,
    target_ips: &[std::net::IpAddr],
    target_port: u16,
    fc: &FilterConfig,
) -> Decision {
    // group_id 不参与匹配；显式读取以避免未使用告警。
    let _ = group_id;
    let req = RequestMeta {
        domain,
        method,
        url_path,
        binary_path,
        target_ips,
        target_port,
    };

    decide(&req, fc).0
}

/// Deny rules inspect every answer. An IP allow selects only the matching
/// addresses, even when several rules share a public audit ID.
pub(crate) fn evaluate_pinned(
    req: &RequestMeta<'_>,
    fc: &FilterConfig,
) -> (Decision, Vec<std::net::IpAddr>) {
    let (decision, matched) = decide(req, fc);
    let mut ips = req.target_ips.to_vec();
    if let Some(rs) = matched.filter(|rs| rs.host.host_type == HostType::Ip) {
        ips.retain(|ip| {
            ruleset_matches(
                &RequestMeta {
                    target_ips: std::slice::from_ref(ip),
                    ..*req
                },
                rs,
            )
        });
    }
    (decision, ips)
}

fn decide<'a>(req: &RequestMeta<'_>, fc: &'a FilterConfig) -> (Decision, Option<&'a RuleSet>) {
    for rs in &fc.rule_list {
        if !ruleset_matches(req, rs) {
            crate::log_debug!(
                "filter",
                "ruleset skipped: name={} prio={}",
                rs.name,
                rs.host.prio
            );
            continue;
        }
        // 命中规则集的语义标识（决策与审计/告警条目携带；未配置为 None）。
        let rule_id = rs.rule_id.clone();
        let rule_id_dbg = rs.rule_id.as_deref().unwrap_or("-");
        // binaryrules：deny/alert 命中即决策；allow 透传（无决策——排序
        // 保证 allow 段最后，透传后落入 targetrules）。
        for br in &rs.binaryrules {
            if !binary_rule_matches(br, req.binary_path) {
                continue;
            }
            match br.action {
                RuleAction::Deny => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=binary action=deny",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return (
                        Decision {
                            action: Action::Deny,
                            reason: Reason::BlacklistMatch,
                            alert: false,
                            rule_id,
                        },
                        Some(rs),
                    );
                }
                RuleAction::Alert => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=binary action=alert",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return (
                        Decision {
                            action: Action::Allow,
                            reason: Reason::BlacklistMatch,
                            alert: true,
                            rule_id,
                        },
                        Some(rs),
                    );
                }
                RuleAction::Allow => {} // 透传。
            }
        }
        // targetrules：首个命中即决策。
        for tr in &rs.targetrules {
            if !METHOD.matches(req, Some(&tr.method)) || !URI.matches(req, Some(&tr.path)) {
                continue;
            }
            match tr.action {
                RuleAction::Deny => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=deny",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return (
                        Decision {
                            action: Action::Deny,
                            reason: Reason::BlacklistMatch,
                            alert: false,
                            rule_id,
                        },
                        Some(rs),
                    );
                }
                RuleAction::Alert => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=alert",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return (
                        Decision {
                            action: Action::Allow,
                            reason: Reason::BlacklistMatch,
                            alert: true,
                            rule_id,
                        },
                        Some(rs),
                    );
                }
                RuleAction::Allow => {
                    crate::log_debug!(
                        "filter",
                        "rule matched: ruleset={} rule_id={} prio={} kind=target action=allow",
                        rs.name,
                        rule_id_dbg,
                        rs.host.prio
                    );
                    return (
                        Decision {
                            action: Action::Allow,
                            reason: Reason::WhitelistMatch,
                            alert: false,
                            rule_id,
                        },
                        Some(rs),
                    );
                }
            }
        }
        // 本规则集无命中 → 链式继续下一规则集（首个规则命中才决策）。
        crate::log_debug!(
            "filter",
            "ruleset no rule hit: name={} prio={}",
            rs.name,
            rs.host.prio
        );
    }

    // 默认策略（全部规则集未命中——无规则集上下文，rule_id 为 None）。
    crate::log_debug!("filter", "no ruleset hit; default policy applies");
    let decision = match fc.default_policy {
        Policy::Allow => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Deny => Decision {
            action: Action::Deny,
            reason: Reason::DefaultPolicy,
            alert: false,
            rule_id: None,
        },
        Policy::Alert => Decision {
            action: Action::Allow,
            reason: Reason::DefaultPolicy,
            alert: true,
            rule_id: None,
        },
    };
    (decision, None)
}

/// 规则集命中判定（host 与可选端口同时匹配；端口缺省表示任意端口）。
fn ruleset_matches(req: &RequestMeta<'_>, rs: &RuleSet) -> bool {
    if rs.port.is_some_and(|port| port != req.target_port) {
        return false;
    }
    match rs.host.host_type {
        HostType::Ip => rs
            .host
            .addr
            .as_deref()
            .map(|addr| TARGET_IP.matches(req, Some(addr)))
            .unwrap_or(false),
        HostType::Host => rs
            .host
            .context
            .as_deref()
            .map(|ctx| DOMAIN.matches(req, Some(ctx)))
            .unwrap_or(false),
    }
}

/// binary 规则命中判定（path 单星 glob；未解析 None 不命中——服务层
/// 前置 binary_not_found 收敛）。
fn binary_rule_matches(br: &crate::model::BinaryRule, binary_path: Option<&str>) -> bool {
    binary_path.is_some_and(|bp| star_glob_match(&br.path, bp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BinaryRule, HostRule, RuleSet, TargetRule};

    fn mk_host_ruleset(context: &str, prio: u32, targets: Vec<TargetRule>) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: format!("rs-{context}"),
            host: HostRule {
                host_type: HostType::Host,
                addr: None,
                context: Some(context.to_string()),
                prio,
            },
            targetrules: targets,
            binaryrules: vec![],
            port: None,
        }
    }

    fn mk_ip_ruleset(addr: &str, prio: u32, targets: Vec<TargetRule>) -> RuleSet {
        RuleSet {
            rule_id: None,
            name: format!("rs-{addr}"),
            host: HostRule {
                host_type: HostType::Ip,
                addr: Some(addr.to_string()),
                context: None,
                prio,
            },
            targetrules: targets,
            binaryrules: vec![],
            port: None,
        }
    }

    fn t(method: &str, path: &str, action: RuleAction) -> TargetRule {
        TargetRule {
            method: method.to_string(),
            path: path.to_string(),
            action,
        }
    }

    fn fc(default: Policy, rule_list: Vec<RuleSet>) -> FilterConfig {
        FilterConfig {
            tls: Default::default(),
            default_policy: default,
            rule_list,
        }
    }

    fn eval(domain: &str, method: &str, path: &str, fc: &FilterConfig) -> Decision {
        evaluate("g", domain, method, path, None, &[], 443, fc)
    }

    // prio 降序链式——高优先级规则集先决策；未命中回退低优先级。
    #[test]
    fn priority_order_chain() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![
                mk_host_ruleset("dual.com", 300, vec![t("*", "/admin/*", RuleAction::Deny)]),
                mk_host_ruleset("dual.com", 100, vec![t("*", "*", RuleAction::Allow)]),
            ],
        );
        // 高 prio 规则集命中 deny。
        assert_eq!(
            eval("dual.com", "GET", "/admin/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // 高 prio 规则集无命中 → 链式回退低 prio allow。
        assert_eq!(
            eval("dual.com", "GET", "/v1/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    #[test]
    fn managed_network_port_is_enforced() {
        let mut rule =
            mk_host_ruleset("api.example.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rule.port = Some(8443);
        let config = fc(Policy::Deny, vec![rule]);
        assert_eq!(
            evaluate(
                "hypershell",
                "api.example.com",
                "GET",
                "/v1/models",
                None,
                &[],
                8443,
                &config,
            )
            .action,
            Action::Allow
        );
        assert_eq!(
            evaluate(
                "hypershell",
                "api.example.com",
                "GET",
                "/v1/models",
                None,
                &[],
                443,
                &config,
            )
            .action,
            Action::Deny
        );
    }

    // host 匹配——type=host glob 命中/不命中。
    #[test]
    fn host_glob_matching() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "*.example.com",
                100,
                vec![t("*", "*", RuleAction::Allow)],
            )],
        );
        assert_eq!(
            eval("a.example.com", "GET", "/", &conf).action,
            Action::Allow
        );
        // 裸域不命中（glob 字面 `.` 分隔）。
        assert_eq!(
            eval("example.com", "GET", "/", &conf).reason,
            Reason::DefaultPolicy
        );
        // 无关域名。
        assert_eq!(eval("other.org", "GET", "/", &conf).action, Action::Deny);
    }

    // host 匹配——type=ip（DNS 预解析 IP 任一命中；CIDR 网段）。
    #[test]
    fn pins_only_winning_cidr() {
        let ips = ["203.0.113.1".parse().unwrap(), "192.0.2.9".parse().unwrap()];
        let req = RequestMeta {
            domain: "test.example",
            method: "CONNECT",
            url_path: "/",
            binary_path: None,
            target_ips: &ips,
            target_port: 443,
        };
        let config = fc(
            Policy::Deny,
            vec![mk_ip_ruleset(
                "192.0.2.0/24",
                100,
                vec![t("*", "*", RuleAction::Allow)],
            )],
        );
        let (decision, pinned) = evaluate_pinned(&req, &config);
        assert_eq!(decision.action, Action::Allow);
        assert_eq!(pinned, ips[1..]);
    }

    #[test]
    fn host_ip_matching() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_ip_ruleset(
                "10.0.0.0/8",
                100,
                vec![t("*", "*", RuleAction::Deny)],
            )],
        );
        let hit = ["10.1.2.3".parse().unwrap()];
        let miss = ["192.168.1.1".parse().unwrap()];
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", None, &hit, 443, &conf).reason,
            Reason::BlacklistMatch
        );
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", None, &miss, 443, &conf).reason,
            Reason::DefaultPolicy
        );
        // 空 IP 集（未解析）：ip 规则集不命中。
        assert_eq!(
            evaluate("g", "cdn.com", "GET", "/", None, &[], 443, &conf).reason,
            Reason::DefaultPolicy
        );
    }

    // targetrules 维度——method + path AND 匹配。
    #[test]
    fn targetrule_method_path() {
        let _serial = crate::logging::testing::serial_guard();
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![t("GET", "/v1/*", RuleAction::Allow)],
            )],
        );
        assert_eq!(eval("a.com", "GET", "/v1/x", &conf).action, Action::Allow);
        assert_eq!(
            eval("a.com", "GET", "/", &conf).reason,
            Reason::DefaultPolicy
        );
        assert_eq!(
            eval("a.com", "POST", "/v1/x", &conf).reason,
            Reason::DefaultPolicy
        );
        // query 剥离。
        assert_eq!(
            eval("a.com", "GET", "/v1/x?q=1", &conf).action,
            Action::Allow
        );
    }

    // action 三态——deny/alert/allow 的 Decision 形态。
    #[test]
    fn action_three_states() {
        let _serial = crate::logging::testing::serial_guard();
        let mk = |action: RuleAction| {
            fc(
                Policy::Deny,
                vec![mk_host_ruleset("a.com", 100, vec![t("*", "*", action)])],
            )
        };
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Deny)),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Alert)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        assert_eq!(
            eval("a.com", "GET", "/", &mk(RuleAction::Allow)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    // action 排序优先级——同规则集内 deny 条目先于 alert 先于 allow
    //（registry 归一化后形态；deny 命中优先）。
    #[test]
    fn action_precedence_within_ruleset() {
        let _serial = crate::logging::testing::serial_guard();
        // 手工构造已排序形态（deny → alert → allow——存储归一化结果）。
        let conf = fc(
            Policy::Deny,
            vec![mk_host_ruleset(
                "a.com",
                100,
                vec![
                    t("GET", "/x", RuleAction::Deny),
                    t("*", "/x", RuleAction::Alert),
                    t("*", "*", RuleAction::Allow),
                ],
            )],
        );
        // deny 段命中优先于 alert 段。
        assert_eq!(
            eval("a.com", "GET", "/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // deny 段 method 不符 → alert 段命中（放行 + 告警）。
        assert_eq!(
            eval("a.com", "POST", "/x", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        // 前段均不命中 → allow 段。
        assert_eq!(
            eval("a.com", "GET", "/y", &conf),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
    }

    // binaryrules——deny/alert 即决策；allow 透传至 targetrules；
    // glob 匹配 binary_path。
    #[test]
    fn binaryrules() {
        let _serial = crate::logging::testing::serial_guard();
        let mut rs = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rs.binaryrules = vec![
            BinaryRule {
                path: "/usr/bin/wget".to_string(),
                action: RuleAction::Deny,
            },
            BinaryRule {
                path: "/usr/bin/curl".to_string(),
                action: RuleAction::Alert,
            },
            BinaryRule {
                path: "*".to_string(),
                action: RuleAction::Allow,
            },
        ];
        let conf = fc(Policy::Deny, vec![rs]);
        // binary deny 命中（优先于 target allow）。
        assert_eq!(
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                Some("/usr/bin/wget"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::BlacklistMatch,
                alert: false
            }
        );
        // binary alert 命中（放行 + 告警）。
        assert_eq!(
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                Some("/usr/bin/curl"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::BlacklistMatch,
                alert: true
            }
        );
        // binary allow（透传）→ target allow 决策。
        assert_eq!(
            evaluate(
                "g",
                "a.com",
                "GET",
                "/",
                Some("/usr/bin/python3"),
                &[],
                443,
                &conf
            ),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::WhitelistMatch,
                alert: false
            }
        );
        // binary 未解析（None）：不命中任何 binaryrule → target allow。
        assert_eq!(eval("a.com", "GET", "/", &conf).action, Action::Allow);
    }

    // 默认策略三态（无规则集命中）。
    #[test]
    fn default_policy_states() {
        let _serial = crate::logging::testing::serial_guard();
        let empty = |p: Policy| fc(p, vec![]);
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Deny)),
            Decision {
                rule_id: None,
                action: Action::Deny,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Allow)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::DefaultPolicy,
                alert: false
            }
        );
        assert_eq!(
            eval("x.com", "GET", "/", &empty(Policy::Alert)),
            Decision {
                rule_id: None,
                action: Action::Allow,
                reason: Reason::DefaultPolicy,
                alert: true
            }
        );
    }

    // port 精确匹配——未声明端口的规则集匹配任意端口。
    #[test]
    fn port_is_enforced() {
        let _serial = crate::logging::testing::serial_guard();
        let mut rs = mk_host_ruleset("a.com", 100, vec![t("*", "*", RuleAction::Allow)]);
        rs.port = Some(8843);
        let conf = fc(Policy::Deny, vec![rs]);
        assert_eq!(
            evaluate("g", "a.com", "GET", "/", None, &[], 8843, &conf).action,
            Action::Allow
        );
        for port in [443u16, 80] {
            assert_eq!(
                evaluate("g", "a.com", "GET", "/", None, &[], port, &conf).action,
                Action::Deny
            );
        }
    }

    // rule_id 传播——规则命中决策携带命中规则集的 rule_id；
    // 默认策略决策为 None（无规则集上下文）。
    #[test]
    fn rule_id_propagation() {
        let _serial = crate::logging::testing::serial_guard();
        let mut hit = mk_host_ruleset("a.com", 100, vec![t("GET", "/v1/*", RuleAction::Allow)]);
        hit.rule_id = Some("rule-a-001".to_string());
        let other = mk_host_ruleset("b.com", 90, vec![t("*", "*", RuleAction::Deny)]);
        let conf = fc(Policy::Deny, vec![hit, other.clone()]);

        // 规则命中（target allow）→ 携带命中规则集的 rule_id。
        let d = eval("a.com", "GET", "/v1/x", &conf);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.rule_id.as_deref(), Some("rule-a-001"));

        // 主机不匹配的规则集不参与 → 默认策略 → rule_id 为 None。
        let d = eval("c.org", "GET", "/v1/x", &conf);
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::DefaultPolicy);
        assert_eq!(d.rule_id, None);

        // 未配置 rule_id 的规则集命中 → 决策携带 None。
        let conf2 = fc(Policy::Deny, vec![other]);
        let d = eval("b.com", "GET", "/x", &conf2);
        assert_eq!(d.action, Action::Deny);
        assert_eq!(d.reason, Reason::BlacklistMatch);
        assert_eq!(d.rule_id, None);
    }
}
