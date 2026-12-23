# macOS 后端支持缺项

Seatbelt 对进程的具体操作实施内核级访问控制。按路径限制文件读写时，它与 Linux Landlock 的职责相近。Hypershell 的 Linux 后端还使用 seccomp 过滤系统调用、namespace 提供私有视图、cgroup 管理任务组。两个后端共用 Policy v1，各自按能兑现的语义接受策略。

## 当前支持

macOS 默认 agent profile 使用 `macos.seatbelt` 和 `fresh`。每个任务从绑定的工作区启动，可运行 Bash、管道和外部工具。默认读取系统工具目录和存在的 Homebrew、Command Line Tools 安装目录，可写范围为工作区和任务 scratch，`HOME` 与 `TMPDIR` 指向 scratch。CLI 默认绑定当前目录，SDK 调用时用 `Sandbox(workspace=...)` 显式指定工作区。默认继承宿主网络。允许子进程意味着运行时只能确认进程组回收，无法确认完整后代回收时会保留 scratch，CLI 可在载荷成功后仍以 125 报告清理失败。[默认 agent profile](../profiles/macos/tool-execution.toml)

启动器准备普通用户身份、环境、工作目录和 umask，并执行 `wall_time`、`stdout_max`、`stderr_max`。两路输出还受任务的合计捕获上限约束。 默认运行时限为 5 分钟。常驻任务可在 `[resources]` 中使用 `wall_time = "unlimited"`。显式 Job 超时、启动握手超时、取消和进程组清理仍然生效。

可信 profile 的 `filesystem.read_write` 可显式授权其他路径。准备阶段解析已存在的路径，并拒绝指向宿主根目录的写授权。Job 只能收窄已有授权。标准设备节点另有默认规则，显式 `deny` 优先。

## Seatbelt 的能力边界

| 策略要求 | macOS 后端行为 |
|---|---|
| 私有系统视图 | SBPL 可以限制访问，但无法创建 Linux 式 PID、挂载、网络、IPC 或 UTS namespace。当前 v1 的 `process_view`、`ipc_scope`、`hostname_scope` 要求 `private` 时，后端在启动前拒绝。 |
| 资源额度 | SBPL 无法按公共字段的语义强制执行 `cpu_max`、`memory_max`、`swap_max`、`pids_max`、`open_files_max`、`disk_max`。macOS profile 省略这六项，显式填写任一项会在解析时报告字段名。禁止创建子进程使用 `execution.allow_child_processes = false`。 |
| 允许子进程后的完整回收 | macOS 启动器回收进程组。若允许 fork，后代可能脱离进程组，此时无法证明已全部回收，运行时会保留 scratch 并报告清理失败。禁止 fork 时，入口退出并确认进程组为空即可确认回收。 |
| Linux 特权和 syscall ABI | Linux capabilities、no_new_privs 和 seccomp 的 ABI 与处置语义属于 Linux。Darwin 有自身的底层操作过滤能力；当前后端会拒绝要求 Linux syscall 过滤保证的策略。[平台架构](architecture.md) |

## 配置入口与支持范围

| 能力 | 配置入口 | macOS 支持范围 |
|---|---|---|
| Mach、IOKit、桌面服务 | `[backend.macos.seatbelt.mach]`、`[backend.macos.seatbelt.iokit]`、`[backend.macos.seatbelt.desktop]` | 按全局 Mach 服务名查询，按 IOKit 用户客户端类授权。Mach 本地注册、IOKit 服务类、偏好域、Darwin 通知和 Apple Events 的非空授权在任务准备阶段拒绝。 |
| 文件元数据与可执行映射 | `[backend.macos.seatbelt.filesystem]` | `metadata_only` 按路径额外授权元数据读取。`executable_map_roots` 按路径授权可执行内存映射。 |
| 进程操作范围 | `[backend.macos.seatbelt.process]` | `signal_scope` 和 `info_scope` 使用 Seatbelt 的 `same_sandbox` 目标匹配，或显式设为 `deny`。 |
| POSIX 命名 IPC | 公共 `[ipc]` | `shm_read`、`shm_write`、`semaphore_names` 按对象名授权。共享内存写入授权包含读取、创建和删除。 |
| Unix socket | 公共 `[ipc]` | `unix_connect_paths` 和 `unix_bind_paths` 按路径授权。绑定路径须落在有效写授权内，可用 `${SANDBOX_TMP}` 指定。显式空列表禁止该方向。 |
| 公共网络 | `[network]` | 显式配置时支持离线策略。macOS 26.6.2 的 SBPL 编译器拒绝 TCP remote 地址中的数值 IP，公共出站白名单当前在准备阶段拒绝。 |
| macOS 回环 TCP | `[backend.macos.seatbelt.network]` | `localhost_tcp_connect_ports` 按端口授权发起 IPv4 和 IPv6 回环 TCP 连接。任务的 TCP 绑定和监听、UDP 以及发往其他 TCP 目的地址的连接均被拒绝。Unix socket 授权由 `[ipc]` 控制。 |

Linux 后端对表中的公共 IPC 操作字段仍报告不支持。

同时省略两个网络表时，任务继承宿主网络。启用 macOS 回环 TCP 时，移除公共 `[network]` 及其子表。两类网络表同时出现会在任务准备阶段报告冲突。空端口列表禁止所有 IP 网络访问。

```toml
[backend.macos.seatbelt.network]
localhost_tcp_connect_ports = [8080]
```

## 运行时缺项

macOS 启动器支持捕获输出的新进程。Python Executor 的 Worker/Pool、交互式 PTY 和切换到其他 UID/GID 需要扩展启动器与任务生命周期管理。

发布物需另外验证安装后的原生二进制和 SDK。构建与测试入口见[部署说明](deployment.md#native-macos-build)。


## 每次调用的资源限额

显式请求内存、CPU 或进程数限制会在启动前被拒绝（126）。省略时保持原行为。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
