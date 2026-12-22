# Namespace / Landlock / seccomp

父进程构建 namespace 计划、可选 Landlock ruleset 与 classic BPF。Exec 子进程按凭证 → namespace（含配置的主机名）→ capabilities → cwd → NNP → 可选 Landlock → 资源限额 → seccomp → ready/go → FD 清理 → exec 的顺序安装。安装失败报告 `{stage, errno}`、退出 125 并回收。没有 NEW_LISTENER、USER_NOTIF action 或 supervisor dispatcher，未实现的 supervisor/approval 标记 trait 已移除。

namespace 改造的运行时与安全边界回归由工作区集成测试覆盖（`cargo test --workspace`）；下文描述实现契约。

## 调用与能力边界

核心库调用顺序如下；CLI `run`/`check` 已通过统一 Runtime 调用这条路径：

```rust
let probe = hypershell_core::capabilities::probe()?;
let plan = LaunchPlan::prepare(snapshot, spec)?.compile_enforcement(&probe)?;
// 保存 plan.enforcement_report 中的能力判断、残留与 DegradeUsed 事件。
let result = Launcher::new()?.execute(plan)?;
```

当前支持 plain/scratch、host/private tmp、v1 继承宿主网络、显式离线网络、Linux 受管代理白名单（可按 `network.proxy_backend` 选择进程内 Rust gateway 或进程级共享 mitmdump），以及非交互或私有 PTY 计划。受管代理使用私有 netns、loopback listener FD handoff 和宿主 bridge；UDP/DPU 等无法保真的控制仍在准备阶段拒绝。见 [文件系统后端](filesystem.md)、[网络边界](network.md)和 [PTY](pty.md)。已接入 memory/pids 硬限制。见 [cgroup 委托与限额](cgroup-delegate.md)。Runtime 提供 output/timeout 限额和进程树回收。见 [Lifecycle](lifecycle.md)。

公开的无限制入口 `experimental_true` 和 `experimental-unconfined` feature 已移除。只有 crate 内的 `cfg(test)` 测试可构造无限制子进程。

在 `required` 模式下，编译从实际委托创建独占 cgroup 叶子，缺少有效委托或安装失败会拒绝启动。显式选择 `external` 时，部署方在启动器所在的 cgroup 管理限额。调用方应保留准备报告和 CLI JSONL 审计。 [资源管理模式](resources.md#资源管理模式) · [审计](audit.md)

## 必需的 namespace 基础层

Linux 使用原生 user/mount namespace，不依赖外部 `bwrap` 二进制。可用条件包括创建 user namespace、建立 UID/GID 映射、私有化 mount propagation、建立隔离根以及使用必要的挂载接口。外层 seccomp、LSM 和 namespace 配额也必须允许这些操作。任一步骤无法完成时停止执行。`namespace_ok` 反映独立子进程的探测结果，实际执行仍必须完成安装。

Linux 从 `[identity]` 和 `[filesystem]` 生成凭证和挂载计划。省略 `[network]` 时沿用启动器的网络 namespace。显式离线策略使用私有网络 namespace 和 seccomp socket 过滤。`[isolation]` 分别决定是否沿用启动器的 PID、IPC 和 UTS namespace。配置的 `hostname` 在可信子进程创建私有 UTS namespace 后设置，载荷的 `sethostname` 调用受 seccomp 限制。 [隔离视图](policy.md#隔离视图)

父进程固定授权源 FD。子进程在空根中安装授权挂载，切换根并断开旧根。`openat2`、`open_tree`、`fsopen/fsconfig/fsmount`、`move_mount` 和 `pivot_root` 用于建立视图。目录授权先用带 `AT_RECURSIVE` 的 `open_tree` 克隆子树，再用 `mount_setattr` 递归收紧挂载属性。缺少该接口时，在私有 namespace 逐个重挂载已固定的可见挂载。只读授权添加 `RDONLY|NOSUID|NODEV`，可写授权添加 `NOSUID|NODEV`，并保留已有的只读、禁执行等限制。文件和精确设备授权只设置单个挂载。

准备阶段用 mountinfo 与 `fstatfs` 校验来源和子挂载。允许的只读来源与拒绝类型见[文件系统](filesystem.md#namespace-文件系统视图)。任何挂载枚举、身份复核、类型检查或属性安装失败都拒绝启动。权限错误同样拒绝。`MS_PRIVATE|MS_REC` 防止安装后的外部挂载传播进沙箱。准备报告的 `directory_grants_recursive` 表示递归行为，各目录授权带有 `nested_mount_count`。类型拒绝包含违规路径和 `f_type`。

执行前锁定 securebits，清除策略要求移除的 capabilities，安装 NNP 和 seccomp，并清理文件描述符。优先用 `close_range(CLOSE_RANGE_CLOEXEC)` 标记关闭。缺少该接口或标志时，初始化路径通过固定的 FD 目录枚举待关闭描述符。这个内部操作独立于载荷的 `/proc` 授权。描述符清理失败会拒绝执行。

这些步骤构成基础隔离。路径不存在可返回 ENOENT，只读挂载写入可返回 EROFS，附加 Landlock 可能返回 EACCES；调用方不能依赖统一的“权限拒绝 errno”。成功执行和实际内容完整性才是隔离测试的判据。

Linux v1 显式授权可写根时，文件与目录的拒绝规则必须安装成功，见 [Linux 根目录授权](policy.md#linux-根目录授权)。其他 Linux v1 策略的 `filesystem.deny` 在私有 mount namespace 内遮蔽已存在的目标目录及其子树。准备阶段规范化绝对路径并解析符号链接。安装覆盖挂载时核验实际目录项，失败时终止任务。准备时不存在的目标警告后跳过。目录遮蔽无需 Landlock，其他已授权的硬链接、副本或 bind 视图继续受各自路径的策略约束。后续宿主目录变动由共享挂载的内核语义决定，安装器不会持续监控或重新遮蔽路径。详见 [Policy v1](policy.md#目录拒绝规则)。

## 可选 Landlock 路径规则

Linux 后端在实际探测可用时构建附加规则，否则记录 `LandlockUnavailable`。选中 Landlock 后，规则构造、FD 处理或安装出错会拒绝启动。较新内核 ABI 仍限制到本实现支持的 ABI3。报告包含 `filesystem_isolation`、`landlock_mode`、`landlock_enabled`、`landlock_reason`、`observed_abi` 与 `enforced_abi`，未启用时 `enforced_abi=0`。

父进程创建只含 `handled_access_fs` 的 ruleset，最高使用 ABI3 的 REFER/TRUNCATE，不发送 ABI4+ 网络、scope、ioctl 或 audit 字段。readonly 允许读取/执行，writable 允许普通文件写入与目录操作；字符/块设备创建位纳入 handled、但不授予，防止在可写目录造设备节点。

ABI1 不请求 REFER，跨目录重命名/链接仍受该 ABI 的限制；ABI1/2 的截断保护由 namespace 只读挂载提供，不再为实际执行计划施加全局 truncate/ftruncate 禁令。文件规则只授予适用于文件的权限，不能把目录专属位传给内核。

挂载源路径从 `/` 开始逐级 `openat(O_PATH|O_NOFOLLOW)`，逐级固定目录 fd，末端也拒绝符号链接 inode。显式授权的链接以已经授权的真实目标为基础构建，Landlock 使用同一批已固定的源对象。准备后的源缺失、链接替换、无效规则或 syscall 错误都使任务启动失败。Landlock 规则随已打开对象生效，宿主并发 rename 仍可能改变对象的名字。详见 [文件系统后端](filesystem.md#namespace-文件系统视图)。

Linux 的设备对象由 `devices_default` 和 `devices_allow` 选定。内置 Linux profile 通过 `allow` 提供包括 `/dev/null` 在内的标准设备。在 `deny` 模式下，显式选择的私有共享内存和标准描述符链接由 Runtime 在任务内创建。其余显式设备在准备时核验固定对象为真实字符或块设备。设备挂载与 Landlock 使用同一个有效设备视图，设备可见性不授予设备节点创建权限。详见 [Linux 设备视图](filesystem.md#linux-设备视图)。

预先打开的文件 fd 不受路径规则或新根可达性约束，因此对额外 `keep_fds` 暂时拒绝。stdio 是调用方显式提供的能力，不能指向不应交给载荷的宿主文件；明确允许的现有设备也属于调用方授予的能力。Landlock ABI3 本身不覆盖所有 ioctl 或 chmod/chown/xattr 等元数据操作；只读挂载补足通过该挂载路径的写入限制，但不撤销 stdio 等预先授予的能力，也不阻止宿主修改共享文件。

## BPF 规则

只支持原生 AArch64 与 x86_64（小端 LP64），二者各用自己的 syscall 表：i386、其他 compat arch、x32 标记及历史 x32 syscall 编码返回 KILL_PROCESS；不能借用 native syscall 编号绕过策略。常规禁止项返回 EPERM：

- 设计附录 C 全列表，含 io_uring、ptrace、跨进程内存、handle 打开、keyring、模块、挂载、chroot 等；补齐现代 mount API、kexec_file_load。
- `clone` 的所有 namespace flags，包括低位 CLONE_NEWTIME。`clone3` 指针不能由 BPF 安全解析，返回 ENOSYS，允许 libc 回到受检查的 clone。
- `setsid` 默认拒绝。可信策略在 `[syscalls]` 中设置 `session_control = true` 可解除这条固定拒绝，显式附加拒绝仍然生效。非交互任务继续拒绝 `setpgid`。交互子进程安装 filter 前建立私有 session/控制终端，允许同 session 内 `setpgid` 供 shell job control；回收按整个 SID 判断。
- 非交互 kill 的非正 pid（包括当前进程组）拒绝；交互允许组信号，但拒绝 `kill(-1)`、Runtime pid 和负 Runtime PGID。tkill 全部拒绝，tgkill 与 queued signals 保护 Runtime。pidfd 发信号/getfd 拒绝，避免以 fd 绕过 pid 检查。嵌入者在 Runtime 使用期间不得改变编译策略时的 Runtime PGID。
- `prlimit64`、`sched_setparam`、`sched_setscheduler`、`sched_setaffinity` 和 `sched_setattr` 仅允许目标 `pid=0`；`setpriority` / `ioprio_set` 仅允许 PROCESS 选择器与 `who=0`。显式 PID/TID（包括自身的数值 ID）及按进程组/UID 批量修改均返回 EPERM，防止通过 Runtime 或 Zygote 模板的非主线程 TID 修改限额、调度或 I/O 优先级。自身操作仍按内核权限执行；classic BPF 无法证明任意数值 TID 属于当前任务。
- TIOCSTI/TIOCLINUX；异步 FD owner/signal 配置、O_ASYNC 启用和相关 ioctl，防止借内核异步通知向 Runtime 发信号。普通 NONBLOCK 配置仍允许。
- Unix deny 时拒绝 `socket(AF_UNIX)`，socketpair 只保留 AF_UNIX STREAM/SEQPACKET。DGRAM pair 可改投外部服务，故拒绝；未经捕获替换的 AF_UNIX stdio 也拒绝。省略 `[network]` 时不安装这组 Unix socket 规则。Managed proxy 模式默认 Unix deny；profile 显式设置 `network.unix_socket_clients = "allow"` 时，仅放开 AF_UNIX 客户端供同一沙箱内的 agent IPC 使用，文件路径上的 Unix socket 继续受文件系统授权约束。离线模式不会接受该例外。
- mknod/mknodat 的字符与块设备创建请求拒绝，避免在关闭 Landlock 时失去这项边界；普通 FIFO 等合法对象仍按文件系统权限处理。
- 实际执行计划依赖 namespace 只读挂载提供截断保护；可写文件允许正常 truncate/ftruncate/O_TRUNC，与 Landlock ABI 无关。内部旧 ABI 补偿构造器仍可用于针对 BPF 的独立测试，不代表默认执行行为。

pid_t、int、ioctl request、fcntl command/flags 按内核取低 32 位，避免高位别名绕过。兄弟进程信号和无 Landlock audit 等残留由 assessment 报告。进程树与资源执行边界见相关文档。

外层已有 listener 时，report 记录 EBUSY 观察；仍安装 flags=0 的普通 filter，不尝试第二根 listener。要求 supervisor 的 profile 明确拒绝，不能静默降级。

## 任务扩展的后端契约

Job 的 `add_read_only`、`add_read_write`（[任务扩展](policy.md#任务扩展)）由编译器并入快照的 `fs()` 授权列表，后端照常执行。实际追加的授权另记录在 `fs().added()`，`PolicySnapshot::expansion()` 由此得出。后端准备时若移除了快照中的授权（例如 `windows.mxc` 的 glob 拒绝规则覆盖的授权），须通过 `PreparedTask::removed_grants()` 报告；`PreparedJob::expansion()` 从快照的追加中去掉这些路径，任务响应的 `expansion` 字段和审计事件 `ExpansionApplied` 均使用该结果。后端只有在 probe 和准备报告中给出 `filesystem.expansion = native|equivalent` 时才会收到带追加授权的任务；Runtime 在选择后端和准备后各检查一次，未报告时以 `policy_unsupported` 拒绝。新后端（例如未来不依赖 PSEC 的 Windows 后端）要支持追加授权，须满足：

- 嵌套在可写授权内的 profile 只读路径（carve-out）必须实际只读，不能被父级可写规则覆盖。
- deny 优先于任何追加授权。
- 不能为追加授权放宽 `/`、设备树或已有的路径别名校验。

各平台实现：Linux 依次挂载父级授权，carve-out 以只读 bind mount 覆盖在可写父目录之上（Landlock 规则只做并集，不承担 carve-out）。macOS Seatbelt 按路径深度依次输出写入许可和 carve-out 的 `deny file-write*`，后出现的规则优先。Windows MXC 依赖只读规则对读写规则的优先级，并拒绝把追加的读写路径嵌套在 profile 只读路径之下。

## macOS Seatbelt 权限

macOS 使用独立的 Seatbelt 后端。sysctl 读取只允许代码中列出的 CPU、内存页和操作系统版本等明确名称。为支持 Darwin `uname()` 和 Python `ctypes` 初始化，也允许精确读取 `kern.hostname` 和 `kern.version`，因此载荷可以看到宿主机名与内核版本。不允许无条件 `sysctl-read` 或 `kern.procargs` / `kern.procargs2`。进程信息隔离还需要显式拒绝 `process-info*`，再仅允许 `same-sandbox` 目标；不能只依赖 `deny default` 和 sysctl 名称白名单。`clean_env` 仍负责清理载荷自身环境，不能替代宿主进程信息隔离。新增 sysctl 名称需单独审查并补充原生平台回归测试。

嵌套在可写授权中的只读授权编译为后置的 `deny file-write*`，使其保持只读。有效 `fs.deny` 编译为显式 Seatbelt 文件拒绝规则，对内置设备、helper 读取和祖先元数据授权同样生效。设备路径落在 deny 根下时也不再添加其隐式读写规则。已有 stdio 描述符仍是显式传入的能力，路径 deny 不承诺撤销它们。

## Windows MXC 网络

有效策略的 `network` 为 `offline`（无出站）、`host`（全允许）或 `proxy`（PSEC 指向任务专用回环代理）。代理模式还记录 `network_proxy_revision`、`network_proxy_backend`、`network_proxy_tls` 与 `proxy_ingress_shape`。准备报告包含 `network_proxy`，执行结果还包含 `network_proxy_audit`。控制器只在授权终止时生成任务 CA，必要时为其补充只读访问权限。透传不需要 CA 或额外文件授权。任务结束后移除策略和 CA。若容器未确认退出，网关保留拒绝请求的端口，避免旧 WFP 规则访问新任务。控制器释放最后一个后端及任务后清理共享网关。

`network_ingress` 表示入站策略。Linux 允许入站时只在宿主回环发布 TCP 端口。MXC 的 `ingress_enforcement` 为 `native`，`mxc_ingress` 表示原生动作。代理模式必须显式允许入站。共享网关故障会影响全部并发代理任务。


## 每次调用的资源限额

Windows 对进程树使用 Job Object 限制总提交内存、活动进程数和 CPU 速率，启动前回读验证。MXC 为启动器预留一个名额，Legacy 服务独立校验并创建作业。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
