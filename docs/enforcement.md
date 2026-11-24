# Namespace / Landlock / seccomp

父进程构建 namespace 计划、可选 Landlock ruleset 与 classic BPF。Exec 子进程按凭证 → namespace（含配置的主机名）→ capabilities → cwd → NNP → 可选 Landlock → 资源限额 → seccomp → ready/go → FD 清理 → exec 的顺序安装。安装失败报告 `{stage, errno}`、退出 125 并回收。没有 NEW_LISTENER、USER_NOTIF action 或 supervisor dispatcher，未实现的 supervisor/approval 标记 trait 已移除。

此次 namespace 改造仅完成编码与编译检查，运行时和安全边界尚待 [测试交接文档](namespace-testing.md) 所列验证；下文描述实现契约，不代表回归已通过。

## 调用与能力边界

核心库调用顺序如下；CLI `run`/`check` 已通过统一 Runtime 调用这条路径：

```rust
let probe = hypershell_core::capabilities::probe()?;
let plan = LaunchPlan::prepare(snapshot, spec)?.compile_enforcement(&probe)?;
// 保存 plan.enforcement_report 中的能力判断、残留与 DegradeUsed 事件。
let result = Launcher::new()?.execute(plan)?;
```

当前支持 plain/scratch、host/private tmp、v1 继承宿主网络或显式离线网络，以及非交互或私有 PTY 计划。见 [文件系统后端](filesystem.md)、[网络边界](network.md)和 [PTY](pty.md)。已接入 memory/pids 硬限制。见 [cgroup 委托与限额](cgroup-delegate.md)。Runtime 提供 output/timeout 限额和进程树回收。见 [Lifecycle](lifecycle.md)。需要选择性出站或 supervisor 时返回 `Unsupported`。

编译时从实际 membership 创建独占 cgroup 叶子，不以 probe 路径/布尔或调用方提供的外部 target 代替限额。无合法委托时必须显式允许 `no_cgroup`；降级在 report 的 `assessment.audit_events` 记录未实施的 memory/pids 硬限制，调用方须保留并输出。真实设置或挂载失败始终拒绝，不静默降级。已提供类型化 AuditSink 和 CLI JSONL，见 [审计](audit.md)。`experimental_true` 公开入口已经移除。无效的 `experimental-unconfined` feature 已移除；只有 crate 内 `cfg(test)` 机制测试可以构造未限制的子进程。

## 必需的 namespace 基础层

Linux 使用原生 user/mount namespace，不依赖外部 `bwrap` 二进制。可用条件包括创建 user namespace、建立 UID/GID 映射、私有化 mount propagation、建立隔离根以及使用现代挂载 API；只允许 Landlock 的容器仍不足以运行这个后端。内核支持某项 syscall 不代表外层 seccomp、LSM 或 namespace 配额允许它；任一步失败都停止执行。`namespace_ok` 反映独立子进程探测结果，真正执行仍必须完成安装。

Linux 从 `[identity]` 和 `[filesystem]` 生成凭证和挂载计划。省略 `[network]` 时沿用启动器的网络 namespace。显式离线策略使用私有网络 namespace 和 seccomp socket 过滤。`[isolation]` 分别决定是否沿用启动器的 PID、IPC 和 UTS namespace。配置的 `hostname` 在可信子进程创建私有 UTS namespace 后设置，载荷的 `sethostname` 调用受 seccomp 限制。 [隔离视图](policy.md#隔离视图)

父进程固定授权源 FD。子进程在空根中安装对应授权挂载，切换根并断开旧根，保留只读路径骨架、只读授权和明确可写授权。`openat2`、`open_tree`、`fsopen/fsconfig/fsmount`、`move_mount`、`mount_setattr` 与 `pivot_root` 是基础安装所需 API，不提供绕过这些步骤的降级路径。目录授权在私有化之后用带 `AT_RECURSIVE` 的 `open_tree` 克隆整棵子树，再用递归 `mount_setattr` 只收紧属性：只读授权设置 `RDONLY|NOSUID|NODEV`，可写授权只设置 `NOSUID|NODEV`，`attr_clr` 为 0，不放宽宿主已有的只读子挂载。文件和精确设备授权不使用递归标志。准备阶段用 mountinfo 与 `fstatfs` 拒绝伪文件系统子挂载；枚举、类型检查或递归属性失败都失败关闭，不忽略 `EACCES`，也不降级为非递归。`MS_PRIVATE|MS_REC` 保持不变，避免安装之后的宿主挂载进入沙箱。执行报告的 `directory_grants_recursive` 为真，每个目录 grant 带有 `nested_mount_count`；类型拒绝的错误包含违规路径和 `f_type`。执行用户内容前锁定 securebits、清除 ambient/bounding/有效等 capabilities，随后由 NNP、seccomp 和 FD 清理阻止重新建立挂载、改变根或借保留的宿主描述符越界。

`readonly` 由只读挂载限制内容和元数据修改，可写授权独立保持其允许的写操作。拒绝无法满足边界的 root、procfs/sysfs/cgroup 或危险设备授权。任务选用 `process_view = "inherit"` 时沿用启动器的 PID namespace，文件系统策略仍拒绝暴露宿主 `/proc`。父进程在宿主侧完成进程树与 cgroup 管理。具体 grant 限制见 [文件系统](filesystem.md)。

这些步骤构成基础隔离。路径不存在可返回 ENOENT，只读挂载写入可返回 EROFS，附加 Landlock 可能返回 EACCES；调用方不能依赖统一的“权限拒绝 errno”。成功执行和实际内容完整性才是隔离测试的判据。

Linux v1 的 `filesystem.deny` 在私有 mount namespace 内遮蔽已存在的目标目录及其子树。准备阶段规范化绝对路径并解析符号链接。安装覆盖挂载时核验实际目录项，失败时终止任务。准备时不存在的目标警告后跳过。目录遮蔽无需 Landlock，其他已授权的硬链接、副本或 bind 视图继续受各自路径的策略约束。后续宿主目录变动由共享挂载的内核语义决定，安装器不会持续监控或重新遮蔽路径。详见 [Policy v1](policy.md#目录拒绝规则)。

## 可选 Landlock 路径规则

Linux 后端在实际探测可用时构建附加规则，否则记录 `LandlockUnavailable`。选中 Landlock 后，规则构造、FD 处理或安装出错会拒绝启动。较新内核 ABI 仍限制到本实现支持的 ABI3。报告包含 `filesystem_isolation`、`landlock_mode`、`landlock_enabled`、`landlock_reason`、`observed_abi` 与 `enforced_abi`，未启用时 `enforced_abi=0`。

父进程创建只含 `handled_access_fs` 的 ruleset，最高使用 ABI3 的 REFER/TRUNCATE，不发送 ABI4+ 网络、scope、ioctl 或 audit 字段。readonly 允许读取/执行，writable 允许普通文件写入与目录操作；字符/块设备创建位纳入 handled、但不授予，防止在可写目录造设备节点。

ABI1 不请求 REFER，跨目录重命名/链接仍受该 ABI 的限制；ABI1/2 的截断保护由 namespace 只读挂载提供，不再为实际执行计划施加全局 truncate/ftruncate 禁令。文件规则只授予适用于文件的权限，不能把目录专属位传给内核。

挂载源路径从 `/` 开始逐级 `openat(O_PATH|O_NOFOLLOW)`，逐级固定目录 fd，末端也拒绝符号链接 inode。显式授权的链接以已经授权的真实目标为基础构建，Landlock 使用同一批已固定的源对象。准备后的源缺失、链接替换、无效规则或 syscall 错误都使任务启动失败。Landlock 规则随已打开对象生效，宿主并发 rename 仍可能改变对象的名字。详见 [文件系统后端](filesystem.md#namespace-文件系统视图)。

有效策略中的精确 `/dev/null` 无论 readonly 或 writable，都在实际传给 `landlock_add_rule` 的同一个 `O_PATH|O_NOFOLLOW` 固定 FD 上执行 `fstat`，要求类型为字符设备且 major/minor 为 `1:3`。普通文件、其他设备、symlink 或检查失败均拒绝执行；不先按路径检查后重新打开目标。内置基线通过显式 writable 授权取得 `/dev/null` 读写能力，不授权整个 `/dev`，也不授予设备节点创建权限。该设备例外仍受有效策略的授权范围约束。

预先打开的文件 fd 不受路径规则或新根可达性约束，因此对额外 `keep_fds` 暂时拒绝。stdio 是调用方显式提供的能力，不能指向不应交给载荷的宿主文件；明确允许的现有设备也属于调用方授予的能力。Landlock ABI3 本身不覆盖所有 ioctl 或 chmod/chown/xattr 等元数据操作；只读挂载补足通过该挂载路径的写入限制，但不撤销 stdio 等预先授予的能力，也不阻止宿主修改共享文件。

## BPF 规则

只支持原生 AArch64 与 x86_64（小端 LP64），二者各用自己的 syscall 表：i386、其他 compat arch、x32 标记及历史 x32 syscall 编码返回 KILL_PROCESS；不能借用 native syscall 编号绕过策略。常规禁止项返回 EPERM：

- 设计附录 C 全列表，含 io_uring、ptrace、跨进程内存、handle 打开、keyring、模块、挂载、chroot 等；补齐现代 mount API、kexec_file_load。
- `clone` 的所有 namespace flags，包括低位 CLONE_NEWTIME。`clone3` 指针不能由 BPF 安全解析，返回 ENOSYS，允许 libc 回到受检查的 clone。
- `setsid` 始终拒绝；非交互继续拒绝 `setpgid`。交互子进程安装 filter 前建立私有 session/控制终端，允许同 session 内 `setpgid` 供 shell job control；回收按整个 SID 判断。
- 非交互 kill 的非正 pid（包括当前进程组）拒绝；交互允许组信号，但拒绝 `kill(-1)`、Runtime pid 和负 Runtime PGID。tkill 全部拒绝，tgkill 与 queued signals 保护 Runtime。pidfd 发信号/getfd 拒绝，避免以 fd 绕过 pid 检查。嵌入者在 Runtime 使用期间不得改变编译策略时的 Runtime PGID。
- `prlimit64`、`sched_setparam`、`sched_setscheduler`、`sched_setaffinity` 和 `sched_setattr` 仅允许目标 `pid=0`；`setpriority` / `ioprio_set` 仅允许 PROCESS 选择器与 `who=0`。显式 PID/TID（包括自身的数值 ID）及按进程组/UID 批量修改均返回 EPERM，防止通过 Runtime 或 Zygote 模板的非主线程 TID 修改限额、调度或 I/O 优先级。自身操作仍按内核权限执行；classic BPF 无法证明任意数值 TID 属于当前任务。
- TIOCSTI/TIOCLINUX；异步 FD owner/signal 配置、O_ASYNC 启用和相关 ioctl，防止借内核异步通知向 Runtime 发信号。普通 NONBLOCK 配置仍允许。
- Unix deny 时拒绝 `socket(AF_UNIX)`，socketpair 只保留 AF_UNIX STREAM/SEQPACKET。DGRAM pair 可改投外部服务，故拒绝；未经捕获替换的 AF_UNIX stdio 也拒绝。省略 `[network]` 时不安装这组 Unix socket 规则。文件路径上的 Unix socket 继续受文件系统授权约束。
- mknod/mknodat 的字符与块设备创建请求拒绝，避免在关闭 Landlock 时失去这项边界；普通 FIFO 等合法对象仍按文件系统权限处理。
- 实际执行计划依赖 namespace 只读挂载提供截断保护；可写文件允许正常 truncate/ftruncate/O_TRUNC，与 Landlock ABI 无关。内部旧 ABI 补偿构造器仍可用于针对 BPF 的独立测试，不代表默认执行行为。

pid_t、int、ioctl request、fcntl command/flags 按内核取低 32 位，避免高位别名绕过。兄弟进程信号和无 Landlock audit 等残留由 assessment 报告。进程树与资源执行边界见相关文档。

外层已有 listener 时，report 记录 EBUSY 观察；仍安装 flags=0 的普通 filter，不尝试第二根 listener。要求 supervisor 的 profile 明确拒绝，不能静默降级。

## macOS Seatbelt 权限

macOS 使用独立的 Seatbelt 后端。sysctl 读取只允许代码中列出的 CPU、内存页和操作系统版本等明确名称。为支持 Darwin `uname()` 和 Python `ctypes` 初始化，也允许精确读取 `kern.hostname` 和 `kern.version`，因此载荷可以看到宿主机名与内核版本。不允许无条件 `sysctl-read` 或 `kern.procargs` / `kern.procargs2`。进程信息隔离还需要显式拒绝 `process-info*`，再仅允许 `same-sandbox` 目标；不能只依赖 `deny default` 和 sysctl 名称白名单。`clean_env` 仍负责清理载荷自身环境，不能替代宿主进程信息隔离。新增 sysctl 名称需单独审查并补充原生平台回归测试。

有效 `fs.deny` 编译为显式 Seatbelt 文件拒绝规则，对内置设备、helper 读取和祖先元数据授权同样生效。设备路径落在 deny 根下时也不再添加其隐式读写规则。已有 stdio 描述符仍是显式传入的能力，路径 deny 不承诺撤销它们。
