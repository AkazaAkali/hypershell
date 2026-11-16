# 专用 Python 模板与一次性 clone

## 启动与信任边界

Rust `execution::zygote::Template` 由调用方的可信控制面显式创建。常驻 `hypershell-template` Rust 线程拥有解释器的 spawn、协议读写、监测和 wait；它不 fork Python SDK 应用，也不链接 `libpython`。

解释器启动参数固定为：

```text
/usr/bin/python3 -I -S -u -c <编译时嵌入的 python/_zygote/template.py>
```

模板源码通过 `include_str!` 嵌入 Rust 产物，不从用户 workspace、PATH、Python 包搜索路径或协议请求加载。固定解释器和系统标准库属于受信宿主输入。`-I` 隔离环境与用户 site，`-S` 禁用 site 初始化，`-u` 禁用标准流缓冲。cwd 固定为 `/`；父进程环境全部清除，只设置：

| 环境变量 | 固定值 |
|---|---|
| `PATH` | `/usr/bin:/bin` |
| `LANG` | `C.UTF-8` |
| `LC_ALL` | `C.UTF-8` |

Runtime 在 exec 前只执行预先准备的原始系统调用：设置 `PR_SET_PDEATHSIG=SIGKILL`，核对父进程身份，并对 FD 3 及以上执行 `close_range(CLOSE_RANGE_CLOEXEC)`。CLOEXEC 保留 Rust 的 exec 错误管道直到 exec 成功，不通过提前关闭该管道掩盖启动失败。解释器 stdin 为控制管道，stdout 为私有 Unix 流 socket，stderr 为 `/dev/null`；使用该 socket 传回 spare 的专用通道 FD；启动证明要求实际打开的 FD 恰为 0、1、2。调用方的密钥环境、任意 FD 和应用地址空间不进入 exec 后的模板。

该解释器是受信控制进程，模板本身不安装用户任务策略或逐任务资源限制。任务策略仅在一次性 clone 内安装，模板只运行编译时固定控制逻辑。用户导入、代码编译和文件读取只能在 clone 安装约束、完成私有 ready/go 且关闭控制 FD 后开始；用户内容不进入模板执行。

## 单线程、GC 与 fork

Python 模板启动时验证隔离标志、固定环境、cwd、绝对系统导入路径和 FD 清单。它读取实际 `/proc/self/status` 的 `Threads:`，要求为 1；检查包含 Python 不知道的原生线程。随后执行 `gc.collect`、`gc.freeze` 并禁用 GC，验证冻结对象数大于零。

每次 `fork_probe` 与创建 spare 前再次检查实际线程数与冻结状态。`Threads != 1` 立即失败，不调用 fork；Python 的多线程 fork `DeprecationWarning` 也提升为错误。实际分支使用 CPython `os.fork` 执行 at-fork 钩子；`fork_probe` 验证注册的 before/parent/child 钩子和子进程 `random` 重播种。它不调用裸 libc fork 绕过 CPython 钩子。

诊断子进程重设 fork 后被清除的 `PDEATHSIG`，并核对父模板 PID，关闭 0、1、2，只保留自己的诊断写管道。它输出固定的单线程、GC、at-fork 与 random 状态后 `_exit`；模板先 wait 确认该子进程已退出并回收，再响应控制面。它不等待用户任务，也不作为 spare 留存。

零堆约束适用于多线程 Rust Runtime 的 fork/clone 到 exec 准备段。专用 CPython 模板已 exec 且经实际单线程检查，`os.fork` 后的可信诊断可以执行 Python 分配和解释器操作；本实现不宣称 Python fork 后零堆。独立 Runtime 与专用解释器进程模型保持不变。

## 固定协议与有界失败

这是模板内部控制协议，独立于公开的 `proto=2` IPC。在固定 `fork_probe` / `shutdown` 基础上，增加 `spare` / `reap`；模板控制通道仍不接收源代码、pickle、模块名、路径、环境值或可调用对象。模板握手和控制消息保持 schema 1，用户任务单独交给选定 clone 的专用通道，其约束指令使用 schema 2：

```json
{"schema":1,"op":"fork_probe"}
{"schema":1,"op":"shutdown"}
{"schema":1,"op":"spare"}
{"schema":1,"op":"reap","pid":12345}
```

请求字段、schema 与操作名严格校验，重复键、未知字段、非法 JSON、缺少换行或超长帧均拒绝。每个 JSONL 帧最多 4096 字节，启动和每次请求使用 3 秒绝对期限；部分帧持续输入不能无限延长期限。Rust 同样验证 ready、forked、spare、reaped 和 bye 的类型、进程身份与固定证明字段；clone 响应还必须匹配递增请求 ID 与 PID。坏响应、EOF 或超时使 controller 失效并进入清理，不在未知状态下重试操作。

Rust `Template::info` 提供已验证的启动证明；`fork_probe` 运行固定诊断，`ensure_spares` 设置空闲目标，`spare_pids` 查询池内 PID，`confine_probe(ClonePolicy)` 消耗一个 spare 并运行固定约束诊断；`shutdown` 显式停止模板并确认清理。调用方应使用显式 `shutdown` 获取清理错误；Drop 仍尝试清理，但只能记录失败。

## spare、资源与约束顺序

`Template::ensure_spares(count)` 将空闲池目标设置为0至32；超出范围的请求直接拒绝。每个 spare 都由干净的单线程模板 `os.fork` 创建，重新设置父死亡信号并核对父 PID；它关闭除自身专用 `SOCK_SEQPACKET` 通道外的全部 FD，检查实际线程数、冻结 GC 和 FD 清单，再发送固定 ready 字节并等待。模板将 Runtime 一侧通道 FD 用 `SCM_RIGHTS` 交给 Rust，随后关闭自己的通道副本。clone 使用一次后立即退出并由模板 wait 回收，永不返回空闲池；controller 按目标补充全新 spare。缩容关闭通道触发等待中的 spare 退出125，并确认其已回收。

`enforcement::ClonePolicy::prepare(snapshot, probe, template_pid)` 只接受可信编译产物 `PolicySnapshot`，复用已有 `LaunchPlan` 的文件系统准备、固定源 FD 的 namespace 计划、可选 Landlock 规则和 seccomp 编译。namespace 为必需基础层；Landlock 使用相同的 `auto|required|off` 模式，默认 auto，关闭时仍需完整安装 namespace。它只支持非交互、清理环境策略，并强制要求真实私有委托 cgroup；即使策略允许 `no_cgroup` 降级，clone 路径仍拒绝缺少 cgroup 的执行。内存/pids 限额、cgroup 控制 FD 与文件系统租约由 Rust 管理；clone 仅接收安装所需的固定 namespace FD 副本。

消费 spare 时，Rust 先核对策略绑定的模板、实际 `/proc/<pid>/status` 的 PPid，写入独占叶子的 `cgroup.procs`，再从 `/proc/<pid>/cgroup` 回读精确成员身份。只有这些步骤成功后才向该 spare 的私有通道发送 schema 2 JSON 指令和 `SCM_RIGHTS` FD。指令包括 `op`、`id`、`seccomp_instructions`、`landlock` 布尔值与 `namespace_fds` 数量。FD 前缀依次为：完全 sealed 的 namespace JSON memfd、完全 sealed 的原生 BPF memfd、仅在启用时存在的 Landlock ruleset、namespace staging FD 与各授权源 FD。诊断指令只包含该前缀。

namespace JSON 使用独立 schema 1，包含 uid/gid、mounts（path/writable/directory/device）和标准路径 aliases；固定 FD 按 staging、mount 源的顺序对应。`directory` 表示该挂载按子树递归克隆。clone 校验严格字段、路径、对象类型、设备身份与 FD 数量，然后建立空 tmpfs 根、挂载授权、断开旧根并放弃 capabilities。限制与 Exec 一致：不暴露宿主 procfs。Rust 准备阶段对目录 grant 根及其子挂载做同一伪文件系统黑名单筛查，模板不得放宽。目录挂载使用 `open_tree` / `mount_setattr` 的 `AT_RECURSIVE`，并设置 NODEV；可写目录不额外设置 RDONLY，宿主上可写的子挂载保持可写。只有显式精确 `/dev/null`（1:3）和 `/dev/tty`（5:0）设备挂载可通过例外校验，且不使用递归标志。基础现代挂载 API 不可用时拒绝执行，不降级为非递归克隆。

BPF 包含既有 Runtime 保护，并增加对模板 PID 的信号保护。memfd 设置 `F_SEAL_WRITE/GROW/SHRINK/SEAL`；clone 检查全部 seals、指令数与精确长度，拒绝截断帧、额外/缺失 FD、重复键、未知字段和不匹配 schema。控制数据最多4096字节，BPF最多4096条指令，无 pickle 或对象反序列化。固定诊断响应保持 schema 1，报告 namespace 已安装及 Landlock 实际启用状态，不能要求 off 模式的 Landlock 字段为 true。

`confine_probe` 不接受源代码，也没有用户模块加载或 callable 分发。它的结果只有在实际子进程正常退出、模板确认 wait 回收、逐任务 cgroup 已清空删除且文件系统资源已释放后才返回。失败路径先杀死并清空逐任务 cgroup，再要求模板回收；任何约束、协议或清理错误均传播并使 controller 失效，随后回收整棵自有模板进程树。

## 回收与后续接口

controller 复用已有 subreaper 与 `ProcessTree`。模板以独立 PGID 启动，waitable root 身份在进程树清理结束前保留，避免 PID 重用时误杀其他进程。协议错误、启动/请求/关闭超时、显式 shutdown 和 Drop 均走自有进程树清理。subreaper 为进程级且持续启用，嵌入者继续遵守现有独占 wait 契约，不争抢 controller 所有的孩子。

父死亡信号和清理测试覆盖自有模板/clone 进程树；Runtime 被 SIGKILL 后仍不保证所有宿主资源必然回收。模板共享 ASLR 等 COW 边界依旧存在；敏感工作可选 ExecBackend。

## 用户任务与公共池

Rust `Runtime` 现在持有可复用的模板池注册表，`ZygoteBackend` 与 ExecBackend 共用 `RuntimeJob` 的准备、排队、运行、停止、终态和回收流程。池以 profile 名选择通用干净模板，容量为1–32个运行加空闲槽位总量，默认2；最多16个池。模板不加载 profile 中的用户模块或应用代码，每个任务仍从其可信 `PolicySnapshot` 单独产生 `ClonePolicy`。池名、调用者手填 PID 和 JSON 快照都不能代替编译授权。

`pool.ensure` 创建或调整实际池，返回 template PID 和当前空闲 spare PID；不能缩到运行中任务数以下。`pool.drop` 在不存在时也成功，在仍被已准备、排队或运行任务引用时拒绝126；shutdown 先停止并回收任务，再关闭模板和剩余 spare。消费后的 clone 不回池，只按空余容量补充全新进程。低层的 `ensure_spares(0..=32)` 继续表示空闲目标，公共 workers 则表示运行与空闲总容量，两者不能混用。

公共 `job.run` 在非空 argv、code、绝对 path、call 中恰选一种。SDK `Executor` 为每次提交注册新的 generation/scratch，并在确认回收后 forget job/policy。code/path 使用 Python 普通 stdout/stderr；call 只接 ASCII `module:qualified_function` 与有限 JSON 对象，按关键字调用，将可 JSON 编码的返回值写入 stdout；导入/调用的 Python print 转到 stderr。用户异常和不能 JSON 编码的返回值是普通非零 Result。`submit` 用 SDK 调度线程返回 Future，`run_async` 用 `asyncio.to_thread`；SDK 只启动 Rust 服务，clone 的 fork 发生在干净模板中。

用户任务在上述 FD 前缀后追加四个 FD：完全 sealed 的 JSON payload memfd、stdin、stdout、stderr。因此准确总数为 `2 + int(landlock) + namespace_fds + 4`，不再固定为六个。payload 来自可信 LaunchPlan，含 cwd、环境、workspace 和任务，UTF-8 JSON 总长最多65,536字节；拒绝重复键、非法值、额外字段、错误 seals/长度和异常 FD 数，不做 pickle 或对象反序列化。模板和 cgroup 控制 FD 不交给用户。

Rust 核对实际父子身份、附着并回读逐任务 cgroup 后，才向选定 spare 发送指令和 FD。clone 为用户任务建立独立进程组，安装 namespace → no-new-privileges → 可选 Landlock → seccomp，重建被捕获的 stdio、可信环境与 cwd，然后经私有通道发送固定 `C` 标记；Rust 收到后才发送 `G`。clone 验证 G 无附带 FD、关闭控制通道，再执行用户导入、文件读取或代码编译。任何安装/协议故障均退出125，不到达用户内容。恶意用户 stdout 不参与 ready/go，也不能伪造实际退出码或回收状态。

Zygote 不再 exec，因此不能依赖 CLOEXEC 清理。namespace 安装临时 FD 在退出安装函数时关闭；spec/BPF/ruleset/source/staging FD 在用户执行前实际关闭，控制通道只保留到 Go。仅允许模板已验证、只读、与已映射运行库对象身份一致的必要 libffi 运行时 FD；它不能包含宿主目录或外部控制能力。此路径仍需按 [测试交接文档](namespace-testing.md) 在不同 Python/libffi 环境验证。

Runtime 以模板 wait 返回的实际退出状态为准，沿用有界二进制输出、timeout、kill、进程组/收养后代回收与最终 cgroup 事件；确认进程清空后才释放 cgroup 和文件系统租约。输出超限不会被静默截断成成功；关闭 SDK 的自有服务会停止运行和排队任务，等其回收后再关闭池。clone 只支持非交互、清洁环境和真实委托 cgroup，允许 no_cgroup 降级的策略也不能跳过这些条件。

系统解释器固定为 `/usr/bin/python3 -I -S`，不自动使用 SDK virtualenv/site-packages。workspace、cwd 和 path 父目录在安装约束后加入 clone sys.path，文件读取权限仍受 namespace 与启用的 Landlock 约束。默认 python-code 不授予 workspace 读取，因此路径/用户模块通常需要显式可信 profile。模板中不运行这些导入，也不由 SDK 预读路径代码来绕过权限。

