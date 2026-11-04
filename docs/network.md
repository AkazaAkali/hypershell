# 网络与 Unix socket

## none / host

`network::validate_policy` 在分配执行资源前校验模式；实际 seccomp BPF 仍由父进程生成、子进程安装。`none` 对 socket 的地址族采用仅保留 AF_UNIX 的默认拒绝白名单，覆盖 IPv4/IPv6、Netlink、Packet 和未来未知族；Unix socket 是否可创建由独立的 unix 策略继续收紧。`unix=deny` 与 none 组合拒绝所有 socket 客户端。

none 的 socketpair 只保留 AF_UNIX STREAM/SEQPACKET，以及 CLOEXEC/NONBLOCK 的合法组合。datagram pair 可以改变对端或经 sendto/sendmsg 向外部 Unix socket 投递，不能当作固定对端 IPC 例外。参数按内核 int 的低 32 位判断，高位别名不会绕过检查。

继承的 socket 是已有网络能力。生产 none 计划强制使用 `/dev/null` stdin 和受字节预算约束的输出管道，交互计划改用独立私有 PTY；即使调用低层 `Launcher::execute` 也不把旧 socket stdio 交给载荷。额外 keep_fds 继续拒绝，其他 FD 经 close_range(CLOEXEC) 清理。

host 不安装端口/域名过滤，IMDS、localhost、内网仍可达，assessment 保留 `HostNetworkUnrestricted` 残留。restricted 在当前最高 ABI3 的执行契约下始终 `Unsupported`，不因可序列化 probe 声称新 ABI 而降为 host。网络 none 使用 syscall 过滤，不声称建立 network namespace。

## Unix 边界与默认 profile

UnixDeny 对 host/none 两种网络模式都采用上述 socketpair 域与类型白名单；STREAM/SEQPACKET 可用于固定对端 IPC，DGRAM 及其它类型拒绝。真实未限制父进程的 positive control 证明 DGRAM pair 可经 sendto/connect 向 fixture 外部 UnixDgram 投递，载荷中的同类入口被过滤；pathname 与 abstract Unix 客户端均被 socket(AF_UNIX) 拒绝。

低层 Launcher 若保留继承 stdio，UnixDeny 在 fork 前用 fstat/SO_DOMAIN 拒绝 AF_UNIX socket stdio；Runtime 或显式捕获使用 null/pipes，交互使用私有 PTY，可正常执行。Host 的 TCP stdio 仍可作为显式网络能力使用，真实回归同时验证了允许与拒绝路径。调用方须保持 stdio FD 稳定，不得在准备/创建期间并发替换。

编译器向所有自定义/内置/继承策略强制加入 `/var/run/docker.sock`、`/run/docker.sock`、`/run/user/{uid}/bus`。canonical、去重与 deny 并集在 normalize/hash 前完成，项目 overlay 不能撤销；准确覆盖的 allow 根会移除，宽授权内部的不可表达 deny 洞明确拒绝。该路径集合不声称单独隔离 Unix connect。

依据：[Linux seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html)、[Landlock ABI 能力边界](https://docs.kernel.org/userspace-api/landlock.html)、[Unix socket 语义](https://man7.org/linux/man-pages/man7/unix.7.html)。
