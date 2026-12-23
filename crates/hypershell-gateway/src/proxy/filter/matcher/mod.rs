//! 四维匹配器与维度抽象。
//!
//! 维度语义：
//! - **单星 glob 通配（domain/method/uri 统一）**：至多一个 `*`、
//!   任意位置；`*` 匹配**任意字符序列**（含 `/`、含空串——`/one/box/*/v1`
//!   命中 `/one/box/a/b/v1`）；裸 `*` 全匹配；无星精确。`?`/`[`/`]`/
//!   `{`/`}`/`\` 一律字面（URL/DNS 合法字符——
//!   见 [`glob`]）。多星形态由配置校验器在注入口判非法（fail-closed）；
//! - domain：通配与精确均 ASCII 大小写不敏感（DNS 名称等价类，
//!   RFC 4343：SNI 为 Agent 可构造输入，大小写变体解析到同一主机，
//!   字节比较将旁路黑名单）；`*.example.com` 不匹配裸域名
//!   `example.com`（glob 天然边界——模式含字面 `.` 分隔）；纯 glob
//!   语义（`..example.com` 等畸形主机可命中通配）；
//! - method：精确与通配均大小写敏感（HTTP 方法按 RFC 9110）；
//! - uri：**匹配对象为路径部分，不含 query string**（自首个 `?` 截断）；
//! - binary：精确全等；`*`/未声明全匹配；无 binary_path 入参时该维度条件
//!   视为匹配通过（条件永真，但仍执行条目判定）；
//! - **target_ip**：CIDR 网段或精确 IP（IPv4/IPv6）；
//!   求值输入 = 请求域名经 DNS 预解析的全部 IP——**任一命中即命中**
//!   （deny 保守：CDN 多 IP 任一在黑名单则拒）；未声明全匹配；
//! - **target_port**：精确或范围（含两端）；求值输入：
//!   明文 = Host 头端口（无则 80）、TLS = 443；未声明全匹配。
//!
//! 条件 `None`（维度未声明，等同 "*"）全匹配；条目命中 = 全部已声明维度
//! 匹配通过（AND 短路）。求值按固定维度顺序
//! `domain → method → uri → binary → target_ip → target_port` 执行。新维度
//! （header 等）经新增 [`DimensionMatcher`] 实现扩展，不改求值遍历。

mod glob;

/// 请求元数据（求值入参的匹配维度视图；`group_id` 仅用于审计/回调，
/// 不参与匹配）。
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct RequestMeta<'a> {
    /// 请求域名（SNI）。
    pub domain: &'a str,
    /// HTTP 方法。
    pub method: &'a str,
    /// 请求路径（可能含 query string——uri 匹配器内部剥离）。
    pub url_path: &'a str,
    /// binary 二进制路径（resolver 连接级解析 Some / 未解析 None）。
    pub binary_path: Option<&'a str>,
    /// 目标 IP 集（请求域名经 DNS 预解析的全部 IP；空切片 = 未解析
    /// ——含 IP 条目的未解析拒绝在服务管道前置收敛为
    /// dns_resolve_error，不进入匹配）。
    pub target_ips: &'a [std::net::IpAddr],
    /// 目标端口（明文 = Host 头端口缺省 80；TLS = 443）。
    pub target_port: u16,
}

/// 单星 glob 匹配（大小写敏感——binaryrules 路径匹配用；语义同
/// method/uri 维度：无星精确、单星任意序列含空串）。
pub(crate) fn star_glob_match(pattern: &str, text: &str) -> bool {
    glob::glob_match(pattern, text, false)
}

/// 维度匹配器抽象（输入请求元数据 + 条目维度条件 → bool）。
///
/// 实现为无状态纯函数（`Send + Sync` 供求值侧共享）。
pub trait DimensionMatcher: Send + Sync {
    /// 判定请求是否命中该维度条件（`None`=未声明，等同 "*" 全匹配）。
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool;
}

/// ASCII 大小写不敏感后缀判定（DNS 名称等价类，RFC 4343；零分配）。
fn ends_with_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    hay.len() >= needle.len()
        && hay.as_bytes()[hay.len() - needle.len()..].eq_ignore_ascii_case(needle.as_bytes())
}

/// ASCII 大小写不敏感前缀判定（零分配）。
fn starts_with_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    hay.len() >= needle.len()
        && hay.as_bytes()[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
}

/// domain 维度匹配器（单星任意位置 glob——后缀
/// `*.suffix`/前缀 `api*`/中间 `api.*.com`；纯 glob 语义——空标签
/// 防御不保留；全维 ASCII 大小写不敏感，RFC 4343）。
pub struct DomainMatcher;

impl DimensionMatcher for DomainMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true; // 未声明维度等同 "*"。
        };
        if pattern == "*" {
            return true; // 裸 * = 全匹配。
        }
        if let Some(suffix) = pattern.strip_prefix('*') {
            // 后缀通配（含 *.suffix 形态）：以 suffix 结尾——纯 glob 语义
            //（*.example.com 不匹配裸域 example.com：模式含字面 '.' 分隔）。
            ends_with_ignore_ascii_case(req.domain, suffix)
        } else if let Some(prefix) = pattern.strip_suffix('*') {
            // 前缀通配 api*：以 prefix 开头。
            starts_with_ignore_ascii_case(req.domain, prefix)
        } else if pattern.contains('*') {
            // 中间星 api.*.example.com：glob（ci）。
            glob::glob_match(pattern, req.domain, true)
        } else {
            // 精确全等（DNS 名称等价类：ASCII 大小写不敏感，RFC 4343）。
            req.domain.eq_ignore_ascii_case(pattern)
        }
    }
}

/// method 维度匹配器（单星任意位置 glob；精确与通配
/// 均大小写敏感——HTTP 方法按 RFC 9110）。
pub struct MethodMatcher;

impl DimensionMatcher for MethodMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true;
        };
        if pattern == "*" {
            return true; // 裸 * 全匹配。
        }
        if pattern.contains('*') {
            // 单星通配（GET* / *ET / G*T）。
            glob::glob_match(pattern, req.method, false)
        } else {
            pattern == req.method
        }
    }
}

/// uri 维度匹配器（单星任意位置 glob——前缀 `/v1/*` /
/// 后缀 `*.js` / 中间 `/one/box/*/v1`（`*` 任意序列含 `/` 与空串）；
/// 匹配路径部分不含 query；大小写敏感）。
pub struct UriMatcher;

impl DimensionMatcher for UriMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true;
        };
        // 匹配对象为路径部分：自首个 '?' 截断 query string。
        let path = req.url_path.split('?').next().unwrap_or("");
        if pattern == "*" {
            return true; // 裸 * = 全匹配。
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            // 前缀模式 /v1/*：path 以 /v1/ 开头（星号前含分隔符）。
            path.starts_with(prefix)
        } else if let Some(suffix) = pattern.strip_prefix('*') {
            // 后缀模式 *.js：path 以 .js 结尾。
            path.ends_with(suffix)
        } else if pattern.contains('*') {
            // 中间星 /one/box/*/v1：glob（cs）。
            glob::glob_match(pattern, path, false)
        } else {
            // 裸值：精确全等。
            path == pattern
        }
    }
}

/// 目标 IP 维度匹配器：CIDR 网段或精确 IP（IPv4/IPv6）。
///
/// 求值输入 = 请求域名经 DNS 预解析的全部 IP——**任一命中即命中**
///（deny 保守：CDN 多 IP 场景任一 IP 在黑名单则拒）。语法合法性由
/// 配置校验器在注入口保证（非法 CIDR 不会进入匹配——此处防御性不命中）。
pub struct IpMatcher;

impl DimensionMatcher for IpMatcher {
    fn matches(&self, req: &RequestMeta<'_>, cond: Option<&str>) -> bool {
        let Some(pattern) = cond else {
            return true; // 未声明维度等同 "*"。
        };
        if pattern == "*" {
            return true; // 显式通配。
        }
        let Some(network) = parse_cidr(pattern) else {
            return false; // 防御性：非法 CIDR（注入口已拒——不可达路径）。
        };
        // 任一解析 IP 落入网段即命中。
        req.target_ips
            .iter()
            .any(|ip| ip_matches_network(ip, &network))
    }
}

/// CIDR 网络（解析形态：地址位 + 前缀长度——族无关统一表示）。
///
/// IPv4 地址在 u128 中**左移 96 位**（占据高 32 位）——前缀语义统一为
/// 「自 MSB 起 n 位」，掩码计算与 IPv6 共用同一表达式；族标志保证
/// IPv4/IPv6 不互通。
struct CidrNetwork {
    addr: u128,
    prefix: u8,
    /// 地址族（V4/V6 不互通：IPv4 地址不命中 IPv6 网段，反之亦然）。
    is_v6: bool,
}

/// 解析 CIDR 或精确 IP（`a.b.c.d[/n]` / `x::y[/n]`；无前缀 = /32 或
/// /128 精确；非法返回 None）。
fn parse_cidr(pattern: &str) -> Option<CidrNetwork> {
    let (addr_str, prefix_str) = match pattern.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (pattern, None),
    };
    let ip: std::net::IpAddr = addr_str.parse().ok()?;
    let (addr, is_v6, default_prefix) = match ip {
        std::net::IpAddr::V4(v4) => (u128::from(u32::from(v4)) << 96, false, 32u8),
        std::net::IpAddr::V6(v6) => (u128::from(v6), true, 128u8),
    };
    let max_prefix = if is_v6 { 128 } else { 32 };
    let prefix = match prefix_str {
        Some(p) => {
            let p: u8 = p.parse().ok()?;
            if p > max_prefix {
                return None;
            }
            p
        }
        None => default_prefix,
    };
    Some(CidrNetwork {
        addr,
        prefix,
        is_v6,
    })
}

/// IP 是否落入 CIDR 网段（同族前缀比较；跨族不命中）。
fn ip_in_network(ip: &std::net::IpAddr, network: &CidrNetwork) -> bool {
    let (addr, is_v6) = match ip {
        std::net::IpAddr::V4(v4) => (u128::from(u32::from(*v4)) << 96, false),
        std::net::IpAddr::V6(v6) => (u128::from(*v6), true),
    };
    if is_v6 != network.is_v6 {
        return false; // 地址族不互通。
    }
    // 前缀全 1 掩码（自 MSB 起 n 位；prefix=0 → 0 全匹配同族）。
    let mask: u128 = if network.prefix == 0 {
        0
    } else {
        u128::MAX << (128 - network.prefix)
    };
    (addr & mask) == (network.addr & mask)
}

/// 命中判断同时覆盖 IPv4-mapped IPv6：`::ffff:a.b.c.d` 实际路由到 IPv4 目标，
/// 因此也不能绕过针对 `a.b.c.d` 的拒绝网段。
fn ip_matches_network(ip: &std::net::IpAddr, network: &CidrNetwork) -> bool {
    if ip_in_network(ip, network) {
        return true;
    }
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| ip_in_network(&std::net::IpAddr::V4(v4), network)),
        std::net::IpAddr::V4(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req<'a>(
        domain: &'a str,
        method: &'a str,
        url_path: &'a str,
        binary: Option<&'a str>,
    ) -> RequestMeta<'a> {
        RequestMeta {
            domain,
            method,
            url_path,
            binary_path: binary,
            target_ips: &[],
            target_port: 443,
        }
    }

    /// 指定目标 IP 集/端口的请求元数据（IP/端口维度测试辅助）。
    fn req_net<'a>(ips: &'a [std::net::IpAddr], port: u16) -> RequestMeta<'a> {
        RequestMeta {
            domain: "a.com",
            method: "GET",
            url_path: "/",
            binary_path: None,
            target_ips: ips,
            target_port: port,
        }
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    // domain 通配边界（`*.example.com` 匹配子域、不匹配裸域）
    // 及单星任意位置扩展（中间/无点星/前缀）。
    #[test]
    fn domain_wildcard_boundaries() {
        let m = DomainMatcher;
        // 子域名命中（含多级子域——任意深度）。
        assert!(m.matches(
            &req("a.example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("a.b.example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 裸域名不命中。
        assert!(!m.matches(&req("example.com", "GET", "/", None), Some("*.example.com")));
        // 前缀串扰不命中（aexample.com 非 example.com 子域）。
        assert!(!m.matches(
            &req("aexample.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 精确全等。
        assert!(m.matches(&req("example.com", "GET", "/", None), Some("example.com")));
        assert!(!m.matches(&req("other.com", "GET", "/", None), Some("example.com")));
        // 未声明维度：全匹配。
        assert!(m.matches(&req("anything.com", "GET", "/", None), None));

        // 中间星 api.*.example.com：命中结构符合的子域深度形态。
        assert!(m.matches(
            &req("api.v2.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        assert!(!m.matches(
            &req("api.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        assert!(!m.matches(
            &req("apiv2.example.com", "GET", "/", None),
            Some("api.*.example.com")
        ));
        // 无点星 *example.com：命中裸域与任意前缀（标准 glob——空串含）。
        assert!(m.matches(&req("example.com", "GET", "/", None), Some("*example.com")));
        assert!(m.matches(
            &req("x.example.com", "GET", "/", None),
            Some("*example.com")
        ));
        assert!(m.matches(&req("aexample.com", "GET", "/", None), Some("*example.com")));
        // 前缀星 api*。
        assert!(m.matches(&req("api.example.com", "GET", "/", None), Some("api*")));
        assert!(m.matches(&req("apiv2.com", "GET", "/", None), Some("api*")));
        assert!(!m.matches(&req("ap.example.com", "GET", "/", None), Some("api*")));
        // 大小写不敏感到达新星形态（ci 贯穿全分发）。
        assert!(m.matches(
            &req("API.V2.Example.COM", "GET", "/", None),
            Some("api.*.example.com")
        ));
    }

    // 大小写变体不旁路（DNS 名称等价类，RFC 4343——SNI 为 Agent
    // 可构造输入，字节比较将旁路黑名单）。
    #[test]
    fn domain_matching_is_case_insensitive() {
        let m = DomainMatcher;
        // 精确：大小写变体命中同一域名。
        assert!(m.matches(&req("EXAMPLE.com", "GET", "/", None), Some("example.com")));
        assert!(m.matches(&req("Example.COM", "GET", "/", None), Some("example.com")));
        // 通配：大小写变体子域命中。
        assert!(m.matches(
            &req("a.EXAMPLE.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("A.Example.Com", "GET", "/", None),
            Some("*.Example.com")
        ));
    }

    // 纯 glob 语义：
    // 空标签/双点主机命中通配；尾点 FQDN 仍不命中（glob 天然边界：
    // 不以 .example.com 结尾）。
    #[test]
    fn domain_wildcard_matches_empty_label_hosts() {
        let m = DomainMatcher;
        assert!(m.matches(
            &req(".example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("..example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        assert!(m.matches(
            &req("a..example.com", "GET", "/", None),
            Some("*.example.com")
        ));
        // 尾点 FQDN 保守不命中。
        assert!(!m.matches(
            &req("a.example.com.", "GET", "/", None),
            Some("*.example.com")
        ));
    }

    // 裸 * 为显式全匹配配置，与 method 维度保持一致。
    #[test]
    fn domain_bare_star_matches_all() {
        let m = DomainMatcher;
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("*")));
        assert!(m.matches(&req("anything.example.com", "GET", "/", None), Some("*")));
        // 退化形态 `*.`（空后缀）：命中以点结尾的畸形主机（纯 glob）。
        assert!(!m.matches(&req("a.com", "GET", "/", None), Some("*.")));
    }

    // uri 匹配语义（表驱动：前缀/后缀/中间星/裸值精确/query 不
    // 参与/特殊字符字面）。
    #[test]
    fn uri_matching_semantics() {
        let m = UriMatcher;
        let cases: &[(&str, &str, bool)] = &[
            // 前缀 "/v1/*"。
            ("/v1/*", "/v1/chat", true),
            ("/v1/*", "/v1/chat?x=1", true), // query 剥离后命中
            ("/v1/*", "/v1/chat/sub", true),
            ("/v1/*", "/v2/chat", false),
            ("/v1/*", "/v1", false), // 不以 /v1/ 开头
            // 后缀 "*.js"。
            ("*.js", "/script.js", true),
            ("*.js", "/script.js?a=b", true),
            ("*.js", "/v1/chat", false),
            ("*.js", "/v1/chat?x=.js", false), // query 不能伪造后缀
            // 裸值精确 "/v1/chat"。
            ("/v1/chat", "/v1/chat", true),
            ("/v1/chat", "/v1/chat?x=1", true),
            ("/v1/chat", "/v1/chat/sub", false),
            ("/v1/chat", "/v2/chat", false),
            // 中间星 "/one/box/*/v1"（* 任意序列含 / 与空串）。
            ("/one/box/*/v1", "/one/box/a/v1", true),
            ("/one/box/*/v1", "/one/box/a/b/v1", true), // 跨段
            ("/one/box/*/v1", "/one/box//v1", true),    // 空串
            ("/one/box/*/v1", "/one/box/a/v1?x=1", true), // query 剥离
            ("/one/box/*/v1", "/one/box/v1", false),    // 结构不符（空标签外的段缺失）
            ("/one/box/*/v1", "/one/box/a/v2", false),
            // 特殊字符字面（[ ] { } 不作 glob 语法；
            // ? 无法直测：URL 路径中即 query 分隔符——字面性归 glob.rs 单测）。
            ("/box/*/v[1]", "/box/x/v[1]", true),
            ("/box/*/v[1]", "/box/x/v1", false), // 非字符类
            ("/box/*/{v}", "/box/x/{v}", true),
            ("/box/*/{v}", "/box/x/v", false), // 非交替
            // 裸 * = 全匹配（三维统一）。
            ("*", "/anything/at/all", true),
        ];
        for (pattern, path, expected) in cases {
            assert_eq!(
                m.matches(&req("a.com", "GET", path, None), Some(pattern)),
                *expected,
                "pattern={pattern:?} path={path:?}"
            );
        }
        // 未声明维度：全匹配。
        assert!(m.matches(&req("a.com", "GET", "/anything", None), None));
    }

    // method 维度语义（精确 / `*` / 未声明 / 单星任意位置；大小写敏感全等）。
    #[test]
    fn method_matcher_semantics() {
        let m = MethodMatcher;
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("GET")));
        assert!(!m.matches(&req("a.com", "get", "/", None), Some("GET"))); // 精确全等
        assert!(m.matches(&req("a.com", "POST", "/", None), Some("*")));
        assert!(m.matches(&req("a.com", "GET", "/", None), None));
        // 单星任意位置（大小写敏感）。
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("G*T")));
        assert!(m.matches(&req("a.com", "GET", "/", None), Some("GET*")));
        assert!(m.matches(&req("a.com", "POST", "/", None), Some("*T")));
        assert!(!m.matches(&req("a.com", "get", "/", None), Some("G*T"))); // cs
        assert!(!m.matches(&req("a.com", "PUT", "/", None), Some("GET*")));
    }

    // 目标 IP 维度：CIDR/精确、任一命中、族不互通、
    // 未声明全匹配、非法模式防御性不命中。
    #[test]
    fn ip_matcher_cidr_semantics() {
        let m = IpMatcher;
        // CIDR 网段命中（网段内/边界/网段外）。
        let ips = [ip("10.1.2.3"), ip("10.255.0.1")];
        assert!(m.matches(&req_net(&ips, 443), Some("10.0.0.0/8")));
        assert!(m.matches(&req_net(&ips, 443), Some("10.1.0.0/16")));
        assert!(!m.matches(&req_net(&ips, 443), Some("10.1.255.0/24")));
        // 精确 IP（无前缀 = /32）。
        assert!(m.matches(&req_net(&ips, 443), Some("10.1.2.3")));
        assert!(!m.matches(&req_net(&ips, 443), Some("10.1.2.4")));
        // 任一命中（CDN 多 IP 场景）。
        let multi = [ip("1.1.1.1"), ip("203.0.113.7")];
        assert!(m.matches(&req_net(&multi, 443), Some("203.0.113.0/24")));
        // IPv6 与族不互通。
        let v6 = [ip("2001:db8::1")];
        assert!(m.matches(&req_net(&v6, 443), Some("2001:db8::/32")));
        assert!(m.matches(&req_net(&v6, 443), Some("2001:db8::1"))); // /128
        assert!(!m.matches(&req_net(&v6, 443), Some("10.0.0.0/8"))); // v6 不入 v4 网段
        let v4 = [ip("10.0.0.1")];
        assert!(!m.matches(&req_net(&v4, 443), Some("2001:db8::/32"))); // v4 不入 v6 网段
                                                                        // /0 全匹配（同族）。
        assert!(m.matches(&req_net(&v4, 443), Some("0.0.0.0/0")));
        // 未声明/显式通配：全匹配。
        assert!(m.matches(&req_net(&ips, 443), None));
        assert!(m.matches(&req_net(&ips, 443), Some("*")));
        // 非法模式防御性不命中（注入口已拒——不可达路径）。
        assert!(!m.matches(&req_net(&ips, 443), Some("10.0.0.0/33")));
        assert!(!m.matches(&req_net(&ips, 443), Some("not-an-ip")));
    }

    #[test]
    fn ipv4_mapped_ipv6_targets_also_match_ipv4_networks() {
        let m = IpMatcher;
        let mapped = [ip("::ffff:169.254.169.254")];
        // The mapped form reaches the IPv4 destination, so an IPv4 deny must
        // also cover the IPv4-mapped IPv6 representation.
        assert!(m.matches(&req_net(&mapped, 443), Some("169.254.169.254/32")));
        assert!(m.matches(&req_net(&mapped, 443), Some("169.254.0.0/16")));
        assert!(m.matches(&req_net(&mapped, 443), Some("::ffff:0:0/96")));
        assert!(!m.matches(&req_net(&mapped, 443), Some("10.0.0.0/8")));
    }
}
