# 网络与 Unix socket

## 继承宿主网络

内置 profile 省略 `[network]`。任务沿用启动器的网络，Hypershell 不额外限制 DNS、入站、出站或 Unix socket。宿主的路由、防火墙和进程权限继续生效。通过文件路径访问 Unix socket、读取 DNS 配置或加载 CA 证书仍需相应的文件系统授权。依赖宿主解析器配置的 Linux 程序通常需要读取 `/etc/resolv.conf`。

## 显式离线策略

Linux 和 macOS 继续支持已有的显式离线策略。需要离线执行的自定义 profile 可使用下列声明。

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

Linux 对离线策略创建私有 network namespace，并编译 `none` 模式的 seccomp 过滤器。过滤器拒绝通过 `socket()` 创建网络客户端，覆盖 IPv4、IPv6、Netlink、Packet 和未知地址族。`allow_private_destinations` 和 `block_cloud_metadata` 这两个布尔值在拒绝全部出站的策略下均无法开放目标。macOS 通过 Seatbelt 拒绝网络操作。需要受控 DNS、出站白名单或 TLS/HTTP 检查时，执行准备返回 `Unsupported`。

继承的 socket 是已有网络能力。离线计划以受控 FD 提供 stdin、stdout 和 stderr，交互计划使用独立私有 PTY。额外 `keep_fds` 会被拒绝，其他 FD 经 `close_range(CLOEXEC)` 清理。

## 离线策略的 Unix socket 边界

Linux 的显式离线策略启用 UnixDeny，拒绝创建 pathname 和 abstract Unix socket 客户端。`socketpair()` 仅保留 `AF_UNIX` 的 `SOCK_STREAM`、`SOCK_SEQPACKET` 及其合法的 `CLOEXEC` 和 `NONBLOCK` 组合，供固定对端 IPC 使用。控制参数按内核 `int` 宽度检查。

Policy v1 按授权路径控制文件系统暴露。若策略不应暴露某个 socket 文件，需从授权范围排除其路径，或拒绝覆盖它的目录。目录拒绝约束该路径下的文件系统访问。详见 [目录拒绝规则](policy.md#目录拒绝规则)。

依据：[Linux seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)、[Landlock ABI 能力边界](https://docs.kernel.org/userspace-api/landlock.html)、[Unix socket 语义](https://man7.org/linux/man-pages/man7/unix.7.html)。
