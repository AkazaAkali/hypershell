# Landlock / seccomp

实现父进程构建 Landlock ruleset 与 classic BPF，子进程按 NNP → Landlock → seccomp → ready/go → FD 清理 → exec 的顺序安装。安装失败报告 `{stage, errno}`、退出 125 并回收；不能忽略 confine 错误后继续执行。没有 NEW_LISTENER、USER_NOTIF action 或 supervisor dispatcher，未实现的 supervisor/approval 标记 trait 已移除。

## 调用与能力边界

核心库调用顺序如下；CLI `run`/`check` 已通过统一 Runtime 调用这条路径：

```rust
let probe = hypershell_core::capabilities::probe?;
let plan = LaunchPlan::prepare(snapshot, spec)?.compile_enforcement(&probe)?;
// 保存 plan.enforcement_report 中的能力判断、残留与 DegradeUsed 事件。
let result = Launcher::new?.execute(plan)?;
```

当前支持 plain/scratch、host/private tmp、network none/host、Unix deny 与非交互/私有 PTY 计划，见 [文件系统后端](filesystem.md)、[网络边界](network.md)与[PTY](pty.md)。已接入 memory/pids 硬限制，见 [cgroup 委托与限额](cgroup-delegate.md)；已接入 Runtime 的 output/timeout 限额和进程树回收，见 [Lifecycle](lifecycle.md)。network restricted、Unix host 和必需 supervisor 仍明确返回 Unsupported。默认 Exec profile 已在委托环境通过 Runtime 与 CLI run 验证，见 [CLI](cli.md)。

编译时从实际 membership 创建独占 cgroup 叶子，不以 probe 路径/布尔或调用方提供的外部 target 代替限额。无合法委托时必须显式允许 `no_cgroup`；降级在 report 的 `assessment.audit_events` 记录未实施的 memory/pids 硬限制，调用方须保留并输出。真实设置或挂载失败始终拒绝，不静默降级。已提供类型化 AuditSink 和 CLI JSONL，见 [审计](audit.md)。`experimental_true` 公开入口已经移除。无效的 `experimental-unconfined` feature 已移除；只有 crate 内 `cfg(test)` 机制测试可以构造未限制的子进程。

## Landlock 路径规则

父进程创建只含 `handled_access_fs` 的 ruleset，最高使用 ABI3 的 REFER/TRUNCATE，不发送 ABI4+ 网络、scope、ioctl 或 audit 字段。readonly 允许读取/执行，writable 允许普通文件写入与目录操作；字符/块设备创建位纳入 handled、但不授予，防止在可写目录造设备节点。

ABI1 不请求 REFER，跨目录重命名/链接仍受该 ABI 的限制；ABI1/2 的截断缺口由 seccomp 补偿。文件规则只授予适用于文件的权限，不能把目录专属位传给内核。

每个规范化路径从 `/` 开始逐级 `openat(O_PATH|O_NOFOLLOW)`，逐级固定目录 fd；末端也拒绝 symlink inode。缺失根、链接替换、无效规则或 syscall 错误都失败关闭，不静默略过。Landlock 规则随已打开对象生效；宿主并发 rename 不保证名字不变。

有效策略中的精确 `/dev/null` 无论 readonly 或 writable，都在实际传给 `landlock_add_rule` 的同一个 `O_PATH|O_NOFOLLOW` 固定 FD 上执行 `fstat`，要求类型为字符设备且 major/minor 为 `1:3`。普通文件、其他设备、symlink 或检查失败均拒绝执行；不先按路径检查后重新打开目标。内置基线通过显式 writable 授权取得 `/dev/null` 读写能力，不授权整个 `/dev`，也不授予设备节点创建权限。scratch 的该设备例外仍受有效策略约束，项目 deny 可移除授权。

预先打开的文件 fd 不受路径规则约束，因此对额外 `keep_fds` 暂时拒绝。stdio 是调用方显式提供的能力，不能指向不应交给载荷的宿主文件；明确允许的现有设备也属于调用方授予的能力。Landlock ABI3 不覆盖所有 ioctl 或 chmod/chown/xattr 等元数据操作，readonly 在此指内容读写规则，不代表完整元数据不可变。

## BPF 规则

只支持原生 AArch64 与 x86_64（小端 LP64），二者各用自己的 syscall 表：i386、其他 compat arch、x32 标记及历史 x32 syscall 编码返回 KILL_PROCESS；不能借用 native syscall 编号绕过策略。常规禁止项返回 EPERM：

- 设计附录 C 全列表，含 io_uring、ptrace、跨进程内存、handle 打开、keyring、模块、挂载等；补齐现代 mount API、kexec_file_load。
- `clone` 的所有 namespace flags，包括低位 CLONE_NEWTIME。`clone3` 指针不能由 BPF 安全解析，返回 ENOSYS，允许 libc 回到受检查的 clone。
- `setsid` 始终拒绝；非交互继续拒绝 `setpgid`。交互子进程安装 filter 前建立私有 session/控制终端，允许同 session 内 `setpgid` 供 shell job control；回收按整个 SID 判断。
- 非交互 kill 的非正 pid（包括当前进程组）拒绝；交互允许组信号，但拒绝 `kill(-1)`、Runtime pid 和负 Runtime PGID。tkill 全部拒绝，tgkill 与 queued signals 保护 Runtime。pidfd 发信号/getfd 拒绝，避免以 fd 绕过 pid 检查。嵌入者在 Runtime 使用期间不得改变编译策略时的 Runtime PGID。
- `prlimit64`、`sched_setparam`、`sched_setscheduler`、`sched_setaffinity` 和 `sched_setattr` 仅允许目标 `pid=0`；`setpriority` / `ioprio_set` 仅允许 PROCESS 选择器与 `who=0`。显式 PID/TID（包括自身的数值 ID）及按进程组/UID 批量修改均返回 EPERM，防止通过 Runtime 或 Zygote 模板的非主线程 TID 修改限额、调度或 I/O 优先级。自身操作仍按内核权限执行；classic BPF 无法证明任意数值 TID 属于当前任务。
- TIOCSTI/TIOCLINUX；异步 FD owner/signal 配置、O_ASYNC 启用和相关 ioctl，防止借内核异步通知向 Runtime 发信号。普通 NONBLOCK 配置仍允许。
- Unix deny 时拒绝 `socket(AF_UNIX)`，socketpair 只保留 AF_UNIX STREAM/SEQPACKET。DGRAM pair 可改投外部服务，故拒绝；未经捕获替换的 AF_UNIX stdio 也拒绝。此规则不声称过滤 Unix connect 的用户指针路径，当前 Unix host 执行明确 Unsupported。
- ABI1/2 拒绝 truncate/ftruncate、open/openat 的 O_TRUNC；openat2 的 open_how 指针不可安全检查，返回 ENOSYS。ABI3 可写文件正常截断，只读文件由 Landlock 拒绝。

pid_t、int、ioctl request、fcntl command/flags 按内核取低 32 位，避免高位别名绕过。兄弟进程信号、host 网络的 IMDS/localhost/内网访问和无 Landlock audit 仍在 assessment 中列为残留；进程树与资源执行边界见相关文档。

外层已有 listener 时，report 记录 EBUSY 观察；仍安装 flags=0 的普通 filter，不尝试第二根 listener。要求 supervisor 的 profile 明确拒绝，不能静默降级。

## macOS Seatbelt 权限

macOS 使用独立的 Seatbelt 后端。sysctl 读取只允许代码中列出的 CPU、内存页和操作系统版本等明确名称。为支持 Darwin `uname()` 和 Python `ctypes` 初始化，也允许精确读取 `kern.hostname` 和 `kern.version`，因此载荷可以看到宿主机名与内核版本。不允许无条件 `sysctl-read` 或 `kern.procargs` / `kern.procargs2`。进程信息隔离还需要显式拒绝 `process-info*`，再仅允许 `same-sandbox` 目标；不能只依赖 `deny default` 和 sysctl 名称白名单。`clean_env` 仍负责清理载荷自身环境，不能替代宿主进程信息隔离。新增 sysctl 名称需单独审查并补充原生平台回归测试。

有效 `fs.deny` 编译为显式 Seatbelt 文件拒绝规则，对内置设备、helper 读取和祖先元数据授权同样生效。设备路径落在 deny 根下时也不再添加其隐式读写规则。已有 stdio 描述符仍是显式传入的能力，路径 deny 不承诺撤销它们。
