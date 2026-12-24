# 网络与 Unix socket

## 继承宿主网络

当 profile 省略 `[network]`，任务沿用启动器的网络。宿主的路由、防火墙和进程权限继续生效。Linux profile 可另外声明 [socket 创建限制](linux-seccomp.md#socket-创建限制)。通过文件路径访问 Unix socket、读取 DNS 配置或加载 CA 证书仍需相应的文件系统授权。依赖宿主解析器配置的 Linux 程序通常需要读取 `/etc/resolv.conf`。

## 显式离线策略

Linux、Windows MXC 和 macOS 支持已有的显式离线策略。需要离线执行的自定义 profile 可使用下列声明。

```toml
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true

[network.egress]
default = "deny"
allow = []

[network.tls]
mode = "passthrough"

[network.http]
rules = []
```

Linux 对离线策略创建私有 network namespace，并编译 `none` 模式的 seccomp 过滤器。默认入站策略下，过滤器拒绝通过 `socket()` 创建网络客户端，覆盖 IPv4、IPv6、Netlink、Packet 和未知地址族。`allow_private_destinations` 和 `block_cloud_metadata` 这两个布尔值在拒绝全部出站的策略下均无法开放目标。macOS 通过 Seatbelt 拒绝网络操作。Linux 的非离线白名单策略使用下一节的受管代理；macOS 的公共出站白名单当前仍在准备阶段拒绝。

继承的 socket 是已有网络能力。离线计划以受控 FD 提供 stdin、stdout 和 stderr，交互计划使用独立私有 PTY。额外 `keep_fds` 会被拒绝，其他 FD 经 `close_range(CLOEXEC)` 清理。

## Linux 入站

离线与代理模式都可在 `[network]` 设置 `ingress_default = "allow"`。该功能要求 `isolation.process_view = "private"`。启动器约每 500 ms 检查私有网络命名空间内的 TCP 监听，最多同时发布 64 个端口，跳过保留的 3128。宿主入口只绑定 `127.0.0.1`，优先使用同一端口，冲突时分配临时端口。服务应监听回环或通配地址。宿主上的其他用户也能连接，请为敏感服务启用认证。该设置不会开放外部出站、UDP 或 Unix 客户端。

发布和撤销时输出日志。监听消失或任务结束时撤销映射。`execution.network_ingress.published` 保留最近 4096 条发布记录，每条包含 `sandbox_port` 和 `host_addr`。启动检查有超时限制。运行中控制通道接收超时会继续等待同一响应，保留已有映射。等待期间暂停发现和新连接处理，工厂进程恢复后自动继续。发现或控制通道失败后撤销映射，并在 `execution.network_ingress.error` 中记录原因。

## 离线策略的 Unix socket 边界

Linux 的显式离线策略启用 UnixDeny，拒绝创建 pathname 和 abstract Unix socket 客户端。`socketpair()` 仅保留 `AF_UNIX` 的 `SOCK_STREAM`、`SOCK_SEQPACKET` 及其合法的 `CLOEXEC` 和 `NONBLOCK` 组合，供固定对端 IPC 使用。控制参数按内核 `int` 宽度检查。

Policy v1 按授权路径控制文件系统暴露。若策略不应暴露某个 socket 文件，需从授权范围排除其路径，或拒绝覆盖它的目录。目录拒绝约束该路径下的文件系统访问。详见 [目录拒绝规则](policy.md#目录拒绝规则)。

## Windows Legacy 回环入站

`windows.legacy` 省略 `network.ingress_default` 时默认拒绝入站。在已有的 `[network]` 中设为 `ingress_default = "allow"`，即可允许本机从 `127.0.0.1` 通过 TCP 连接入口程序在 `127.0.0.1` 上的任意端口。程序可自行选择端口，调用方无需将端口写入 Profile。

Legacy 使用 WFP 按入口映像和本次作业登录身份授权。该设置不放行非回环、IPv6 或 UDP 入站，也不改变 `network.egress`。本机其他进程也可能发起连接，敏感服务应自行认证客户端。详见 [Windows Legacy](windows-legacy.md#loopback-tcp-ingress)。

## Windows MXC 受管代理

| 配置 | 模式 | MXC 策略 |
| --- | --- | --- |
| 显式离线（默认 profile） | `offline` | 拒绝出站及宿主回环，按 ingress_default 控制入站 |
| 省略整个 `[network]`，并从 required_controls 移除 network | `host` | 允许出站、入站及宿主回环 |
| 非空白名单 | `proxy` | 默认拒绝出站，仅通过 PSEC 指定的 IPv4 回环 HTTP 代理访问 |

代理模式要求显式设置 `network.dns = "inherit"`。旧代理配置中的 `deny` 或 `controlled` 需要手动迁移。沙箱不能直接连接 DNS 端口，但 Windows DNS Client 可以代为解析白名单之外的域名。此类查询不经过网关审计，存在 DNS 数据外泄风险。需要禁止系统解析时，请使用默认离线配置。

每个控制器按需启动一个共享的 AppContainer Rust 网关，控制器在恢复网关线程前将匿名管道句柄复制到目标进程。控制请求超时（30 秒）会终止该网关，影响所有共享任务。未确认清理的端口累计到 256 个时，现有任务继续运行，新任务改用新身份。WFP 将每个任务限制到自己的回环端口，`allowedProxyPeer` 绑定网关身份。网关按端口选择策略、CA 和审计。共享进程被攻破可能泄露所有并发任务的密钥和流量，单个任务也可能耗尽网关资源。报告中 `gateway = "shared"` 和 `gateway_instance` 标识共享实例。

`ingress_default = "allow"` 允许私有网络入站。离线和代理模式都拒绝宿主回环与直接出站。MXC 代理必须显式允许入站，省略或设置为 `deny` 会导致策略校验失败。有效策略中的 `network_ingress` 和 `mxc_ingress` 分别表示请求和原生动作，`ingress_enforcement` 为 `native`。此映射需要在目标 Windows 版本验证入站隔离。无法创建身份或启动代理时任务失败。参见 [Windows 验收步骤](../tests/windows/README.md#mxc-network-acceptance)。宿主进程的 PID 尚未核验。仅支持 Rust 引擎，不提供 UDP、SOCKS 或 Unix socket 放行。

MXC 注入 `HTTP_PROXY` 和 `HTTPS_PROXY`，移除 `NO_PROXY` 和 `ALL_PROXY`。忽略环境变量的 WinHTTP 客户端可能需要显式指定代理。授权终止时，任务临时目录中的网关 CA 通过环境变量提供，不写入系统信任库。

| 客户端 | `passthrough` | `authorized_termination` |
| --- | --- | --- |
| Schannel、.NET | 使用原有系统信任库 | 未信任任务 CA 时证书校验失败 |
| OpenSSL、Node、Python requests | 使用原有信任配置 | 支持相应变量时使用 `SSL_CERT_FILE`、`NODE_EXTRA_CA_CERTS`、`REQUESTS_CA_BUNDLE` |

Windows 和 Linux 的 Rust 代理都按 CONNECT 主机和端口求值，固定 DNS 地址，只连接匹配规则允许的 IP。透传检查首段 TLS ClientHello（最多 16 KiB），域名目标必须提供匹配的可见 SNI。仅 IP 字面量目标允许无 SNI 或非 TLS 流量。域名目标的首个 ClientHello 若含 ECH 扩展（包括 GREASE 探测），即使外层 SNI 匹配也会被拒绝，审计原因为 `sni_mismatch`。透传无法检查加密的 HTTP `Host` 或 `:authority`。要防止 HTTP 域名前置或限制方法和路径，须启用授权终止。

## Linux 受管代理白名单

Linux 非离线网络策略使用受管代理执行域名、IP、端口和 HTTP 方法/路径过滤。代理运行在宿主网络命名空间；任务进入私有 network namespace，通过 loopback 上的代理入口访问外部网络。

`[network].proxy_backend` 选择实际代理引擎，缺省为 `rust`：

```toml
[network]
ingress_default = "deny"
dns = "deny"
allow_private_destinations = false
block_cloud_metadata = true
proxy_backend = "rust" # 也可以设置为 "mitmdump"
```

- `rust`（默认）：使用进程内 Hypershell 网关。任务共享代理进程，但策略与 CA 按每任务唯一 `container_id` 隔离；bridge 连接前用源端口登记容器身份。网关随 Hypershell 进程退出。
- `mitmdump`：每个 Hypershell 进程懒启动并复用一个标准 `mitmdump`。同一进程内的任务共享监听端口和 mitmdump CA，但各自持有独立策略文件和审计文件；bridge 连接前用源端口登记任务身份，addon 按该归属执行对应策略。sidecar 由 Linux backend/runtime 的进程租约管理，最后一个 backend 释放时停止；异常退出后下一次任务会重新拉起。

两种后端共用相同的沙箱入口、代理环境变量、CA 路径、结果报告和审计模型。任务结果中的 `network_proxy.backend` 给出实际使用的引擎；选择 `mitmdump` 会进入有效策略和 `policy_hash`。

```text
任务进程
  → HTTP_PROXY / HTTPS_PROXY = http://127.0.0.1:3128
  → 沙箱 netns 内的监听 FD
  → 受信 launcher bridge（在宿主 netns 发起上游连接）
  → Hypershell gateway 或共享 mitmdump（CONNECT / MITM / 策略求值 / 审计）
  → 策略允许的目标
```

监听 FD 在任务进入私有 netns 后创建，再经 `SCM_RIGHTS` 交给 launcher。launcher 验证收到的描述符确为 IPv4 loopback 上的 TCP 监听 socket，拒绝非 stream/TCP/未监听描述符和意外 ancillary message。bridge 只连接宿主 loopback 上的代理端点；任务不能从 bridge 取得任意宿主网络能力。seccomp 只允许 `AF_INET`/`AF_INET6` socket；由于 netns 没有外部路由，忽略代理环境变量并直接发起的外部连接仍会失败。`AF_VSOCK`、`AF_PACKET`、Netlink、pathname/abstract Unix socket 客户端均被拒绝，仅保留相关进程间的固定对端 Unix `socketpair`。

需要把 CLI、gateway 或 worker 都放进同一任务运行时，由它们通过本地 Unix
socket 传递工具调用时，可在受管代理 profile 中显式放开：

```toml
[network]
unix_socket_clients = "allow"
```

默认值为 `deny`。`allow` 只为 `NetMode::Proxy` 增加 `socket(AF_UNIX)` 客户端
能力，不放开离线策略，也不改变 `socketpair` 的固定对端限制。Linux classic
seccomp 无法按 `connect()` 的 socket 路径过滤，因此这是粗粒度信任声明：

- 只应在 agent 的 gateway/worker 也会落入同一任务 netns 时启用；
- agent 授权目录中不得出现宿主上未沙箱化的控制 socket；
- Hermes 应停止宿主 gateway 或使用私有 home；
- JiuwenSwarm 应使用任务内 worker，不能复用宿主 resident worker。

该选择进入有效网络策略和 `policy_hash`。如果只需要 agent 内部 IPC，优先把 IPC
迁移到私有 netns 内的 TCP loopback 或继承的 `socketpair`，以便继续使用默认
`unix_socket_clients = "deny"`。

启用条件：

- `ingress_default` 可选 `"deny"`（默认）或 `"allow"`
- `[network.egress]` 至少有一条允许规则
- 每条规则使用 `protocols = ["tcp"]`
- 每条规则使用 `inspection = "l7"`
- `enforcement = "host"`
- `[network.tls].mode = "authorized_termination"`，或在 Rust 引擎上使用 `passthrough`（所有规则为 `l4` 且无 HTTP 规则）

示例 profile 见 [linux-network-proxy.toml](../profiles/linux-network-proxy.toml)。可先复制并修改目标：

```bash
hypershell profile init linux-network-proxy
```

代理规则会执行以下控制：

- `hosts`：精确 FQDN，按 TLS SNI 或 HTTP `Host` 匹配。
- `cidrs`：目标 DNS 解析结果命中任一 CIDR 才可继续。
- `ports`：CONNECT 端口或 HTTP Host/authority 端口必须命中。
- `inspection = "l7"`：代理终止 TLS 后按域名、IP、端口与 HTTP 规则求值。使用 Rust 透传时必须声明 `inspection = "l4"`。
- `network.http.rules`：按精确 HTTP 方法与绝对路径执行 allow/deny；未配置 HTTP 规则时只执行目标地址、端口和协议授权。
- `allow_private_destinations = false`：额外拒绝回环、RFC1918、link-local、ULA 和 IPv6 link-local 目标。
- `block_cloud_metadata = true`：无论私网开关如何，都拒绝常见云元数据地址。

目标域名到 IP 集合的解析缓存有效期为 30 秒；缓存满时淘汰最早过期的条目。策略求值得到的 IP 集合会固定用于本次目标 TCP 连接，避免求值后再次 DNS 解析造成 DNS rebinding。每个任务最多保持 64 条活跃 bridge 连接；发生 `EMFILE` 等暂时性资源压力时 accept 循环退避重试，不会因单次错误永久退出。Rust 后端为每个任务生成新 CA；mitmdump 后端使用该共享进程生成的 CA。

两种后端都在宿主侧专用运行时目录生成两份公开文件，目录由 Hypershell 为当前任务或共享代理实例分配，例如 `/tmp/hypershell-gateway-ca-<pid>-<seq>/`：

- `proxy-ca.pem`：独立代理 CA，供 `NODE_EXTRA_CA_CERTS`、`DENO_CERT` 这类增量信任客户端使用；
- `proxy-ca-bundle.pem`：宿主系统根证书、继承的 CA 与代理 CA 合并出的完整 bundle，供 `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`、`CURL_CA_BUNDLE`、`GIT_SSL_CAINFO` 等替换默认信任的客户端使用。外部 CA 文件只解析并重新编码有效的 X.509 `CERTIFICATE` 块，私钥、注释、CSR、CRL 和无效块不会进入 bundle。

Linux backend 在用户策略和 Job 文件系统限制编译完成后，把该专用公开目录以只读 mount 投影到沙箱内的同一绝对路径；环境变量也指向该绝对路径中的两个文件。目录按任务或共享服务实例固定，不引入全局 `/etc` 或 `/run` 控制目录，也不要求策略声明 `${SANDBOX_TMP}`。这些运行时路径不进入用户策略或 `policy_hash`，也不暴露整个 scratch。

用户策略对祖先目录的普通只读或读写授权不会导致 CA 准备失败：最终挂载会用精确只读目录覆盖运行时路径，沙箱不能写入或替换 CA 文件。用户对不可见目录的普通 deny 也不会遮住该运行时 CA；如果策略通过已有目录挂载显式遮蔽该运行时目录，准备阶段会明确报冲突。CA 私钥只保留在宿主代理侧。Sandbox 内自动设置 HTTP/HTTPS/WS/ALL/Docker/NPM/Yarn/Bundle/Pip 等代理变量，清空 `NO_PROXY` 及其相关变体，并设置 Electron/Node 代理开关；上述增量/替换型 CA 环境变量分别指向独立证书和完整 bundle。

任务结束时等待已有 bridge 连接收尾，超过等待预算后强制关闭剩余连接：Rust 后端清理该任务的代理规则、CA 运行目录、证书缓存和关联审计；mitmdump 后端清理该任务的策略与审计，共享代理进程及其公开 CA 文件保留给后续任务，并随 backend/runtime 释放或 Hypershell 进程退出而停止。允许列表、CA 或代理配置缺失时代理 fail-closed。

任务准备报告中的 `enforcement.details.network_proxy` 给出代理模式、实际后端（`backend`）、沙箱入口、宿主端点以及任务实际使用的 `ca_certificate`/`ca_bundle` 路径；代理审计条目位于任务执行结果 `execution.network_proxy_audit`，包含域名、方法、路径、动作、原因、目标 IP、状态码和命中规则 ID。审计读取、解析或队列容量错误位于 `execution.network_proxy_audit_errors`；该数组非空时表示审计捕获不完整。两种后端使用同一 `AuditLogEntry` 结构和 `audit.record_allowed` 过滤语义；关闭 `record_allowed` 只过滤放行条目，不会让放行记录挤掉拒绝记录。

拒绝路径的响应不由审计结果决定：即使审计写入失败，代理仍返回策略拒绝或关闭连接，不会继续转发到目标。Rust 后端为每个已允许转发的请求建立待完成审计记录：收到上游响应头后记录 allow 和真实状态码；上游连接、TLS 或流 I/O 失败以及超时分别记录 `target_tls_error`、`target_io_error`、`connection_timeout`；任务或客户端在响应前中止时记录 `request_aborted`。任务收尾会先移除策略阻止新请求进入转发，再关闭入口、取消并等待在途请求完成审计后采集结果；超过有界等待时间会在 `network_proxy_audit_errors` 中报告。每个任务每个动作的审计容量为 4096，`record_allowed = true` 时若容量耗尽或交付失败，客户端收到 503，但允许请求已经发送到目标，可能产生上游副作用。mitmdump 后端在拒绝分支先设置 403 再审计；允许请求在响应阶段写 allow，上游失败或客户端中断时按协议阶段记录对应 deny 原因；审计写失败时将响应替换为 503。任务收尾通过私有运行目录中的 finish/ack 屏障确认在途请求已结算，再读取并清理审计文件；无响应确认会作为审计错误报告。与 Rust 后端一样，已经发出的允许请求不能撤回。审计写失败同时记录到 mitmdump 运行日志。

代理验证上游证书时使用系统根和宿主继承 CA，并追加显式 `HYPERSHELL_UPSTREAM_CA` / `HYPERSHELL_UPSTREAM_CA_DIR`（兼容 `HYPERSHELL_MITM_UPSTREAM_CA` / `HYPERSHELL_MITM_UPSTREAM_CA_DIR`）配置的证书；合并结果不包含代理 CA。Rust 和 mitmdump 后端使用同一合并逻辑，因此沙箱客户端与代理上游对系统根、继承 CA 的信任来源保持一致。显式配置缺失、不可读或不含有效证书时在任务准备阶段 fail-closed；未配置显式上游 CA 且平台默认根证书为空时仍可启动，但 TLS 上游校验会因信任库为空而拒绝连接。

mitmdump 后端会核对 CONNECT 目标、TLS SNI 与 HTTP `Host`/authority；任一不一致即返回 403，并以 `authority_mismatch` 记录 deny 审计。目标在返回响应头前断开时，Rust 网关和 mitmdump 后端都会返回 502 并写入目标失败 deny 审计。

网络声明会进入 `document_hash`，并作为有效策略的一部分进入 `policy_hash`；修改域名、CIDR、端口、Unix socket 客户端策略、TLS 或 HTTP 规则会改变有效策略摘要。

### mitmdump 后端

选择 `proxy_backend = "mitmdump"` 时，Rust 网关按以下顺序寻找可执行文件：

1. `HYPERSHELL_MITMDPUMP_BIN`（必须是绝对路径）；
2. 与 `hypershell` 同目录的 `mitmdump`；

不搜索任务可影响的 `PATH`，以免工作区中的伪可执行文件被宿主侧直接运行。

该后端直接运行标准 `mitmdump`。启动时显式设置 `ssl_insecure=false` 并传入由 Hypershell 合并的私有上游信任 bundle；已验证版本为 mitmproxy 12.3.1，更旧版本不受支持。策略 addon 内嵌在 Hypershell gateway 中，启动时写入本次进程私有的 `0700` 运行目录，不需要单独安装或指定 addon。开发时仍可用 `HYPERSHELL_MITMDPUMP_ADDON` 指向替代脚本。

```bash
export HYPERSHELL_MITMDPUMP_BIN=/path/to/venv/bin/mitmdump
```

每个 Hypershell 进程最多保持一个活跃的 `mitmdump`，同一进程内通过 SDK、`serve` 或并发任务执行的多个 job 复用它，不会按任务数重复启动代理。每个 job 只增加策略 JSON、源端口映射和审计文件；策略与审计由任务唯一的 `container_id` 隔离。Linux backend/runtime 释放时 sidecar 随之停止，下一次需要 `mitmdump` 的任务会按需重新启动。独立的 `hypershell run` 命令本身就是一个 Hypershell 进程，因此仍会拥有自己的一个 `mitmdump`。

代理进程内存按 Hypershell 进程计算，不随该进程内任务数量线性增加。标准 `mitmdump` 注册策略 addon 后存在固定驻留开销，具体数值随 Python、mitmproxy 版本和 addon 行为变化，应在目标部署环境中测量。该开销是每个 Hypershell 进程一份，而不是每个任务一份。私有上游 CA 通过 `HYPERSHELL_UPSTREAM_CA` / `HYPERSHELL_UPSTREAM_CA_DIR` 配置，兼容原有 `HYPERSHELL_MITM_UPSTREAM_CA` / `HYPERSHELL_MITM_UPSTREAM_CA_DIR`。

## 网关内存测量

Windows 可用 `python tests/windows/smoke.py --runtime <路径> --measure-gateway` 采集 1、4、16 个并发任务的控制器与网关内存，详见 [Windows 验收步骤](../tests/windows/README.md#shared-gateway-checks)。

Linux Rust 网关在 Hypershell 进程内运行，无法像独立服务一样只读取一个专属 RSS。仓库提供
独立的 release harness，使用 `/proc/self/status` 的 `VmRSS`/`VmHWM` 和
`/proc/self/smaps_rollup` 的 PSS 测量以下阶段。测试目标和负载客户端运行在
独立子进程中，因此父子进程的 RSS/PSS 不会混入测量结果：

- 测量进程基线；
- 初始化网关；
- 配置单容器策略和 CA；
- 32 次预热与 800 次并发请求；
- 请求结束 1 秒后的稳态。

运行：

```bash
RUNS=3 ./tools/measure-gateway-memory.sh
```

报告中的关键字段：

- `gateway_init_rss`：初始化 Tokio runtime、监听器和网关服务的 RSS 增量；
- `policy_and_ca_rss`：容器策略与 CA 的 RSS 增量；
- `load_peak_over_configured_rss`：并发负载相对配置完成态的增量；
- `peak_rss_during_load_kib`：负载期间 VmRSS 峰值；
- PSS 用于估算多进程共享页后的实际占比。

这是组件级近似测量：harness 与正式 Hypershell 使用同一网关代码和依赖，但不包含
sandbox bridge、hypershell 控制面或其他 job 的分配。正式部署内存应在运行
Hypershell 的父进程上采样 VmRSS/PSS，并结合任务并发和环境变量观察。

架构、编译配置、mitmdump/Python 版本和工作负载都会影响结果，应以目标部署环境
运行上述 harness 得到的 VmRSS/PSS 为准。这是增量运行时分配测量：进程基线中已经
驻留的二进制、动态库和共享只读页不会被重复计入初始化增量；如果需要完整机器驻留
成本，应结合正式 Hypershell 父进程的 VmRSS/PSS 和 `smaps` 文件映射分析。

当前限制：

- HTTP/HTTPS 以外没有透明隧道；UDP、ICMP 和任意 TCP 透传不会建立。
- 当前不提供 SOCKS4/SOCKS5 客户端入口。
- 不支持 DPU 执行；`enforcement = "dpu"` 或 `"both"` 在准备阶段拒绝。
- Rust 引擎支持仅含 L4 规则的 CONNECT 透传。mitmdump 仅支持授权终止。
- 应用应遵循标准代理环境变量。授权终止需要 SNI。透传到域名时也要求匹配 CONNECT 目标的 SNI。

依据：[Linux seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)、[Landlock ABI 能力边界](https://docs.kernel.org/userspace-api/landlock.html)、[Unix socket 语义](https://man7.org/linux/man-pages/man7/unix.7.html)。
