# Lifecycle / 退出码

`execution` 提供 `JobSpec`、`PreparedJob`、`JobHandle`、`JobResult`、统一的具体 `Runtime` 入口。CLI `run`/`check` 与 IPC `serve` 已共用该入口，没有绕过 Runtime 的 CLI/IPC 执行入口。Linux 的 ExecBackend 与已实现的 ZygoteBackend 共享 Runtime，保留实际使用的 ExecutionBackend 接口；macOS 仅提供命令执行。服务的注册表、断线与退出清理约定见 [proto=2](protocol.md)。

## 调用与状态

调用方先通过 PolicyCompiler 得到不可变 snapshot，检查并保存准备结果的 enforcement report：

```rust
use hypershell_core::execution::{ExecutionBackend, JobSpec, Runtime, TerminationReason};
use std::time::Duration;

let runtime = Runtime::probe?;
let job = JobSpec::new(snapshot, ["/bin/false"]);
let prepared = runtime.prepare(&job)?;
// 保存 prepared.enforcement_report，包括显式降级与残留。
let handle = runtime.execute(prepared)?;
let result = runtime.wait(&handle, Duration::from_secs(10))?;
assert_eq!(result.reason, TerminationReason::Exited { code: 1 });
runtime.shutdown?;
```

`Runtime::run(job)` 包含 prepare/execute/等待完成。异步接口的 `wait` 参数只限制本次等待，超时返回 `WaitTimeout`，任务继续执行；执行期限由 snapshot/JobSpec 决定。重复 wait 返回同一结果。`terminate(id, Killed | Revoked)` 发出停止请求，首次请求保留其原因，随后 wait 确认回收。其它终止原因不能作为控制面请求。

`PreparedJob::discard(self)` 显式释放尚未执行计划的 scratch/cgroup，返回清理错误；两类资源均尝试释放。`check` 和 `run` 的执行前审计失败/中断路径使用此接口，避免 Drop 隐藏清理故障。CLI 的信号取消和输出回放约定见 [CLI](cli.md)。

状态从 `Accepted → Prepared` 开始；只有 ready/go 后观察到 exec 错误管道正常关闭才进入 `Running`。排队取消或 setup 失败不伪造 Running。终态后确认清理才追加 `Reaped`；基础设施错误返回 `RuntimeError`、`reaped=false`，不会声称已完成回收。准备失败直接返回 `ExecutionError`。Job ID 与 prepared/handle 的 backend 归属由库生成，不能跨 backend 提交或等待。

一个 Runtime 的常驻 launcher 串行创建和回收任务，collector 线程只提交计划、收集结果。执行超时从 exec 确认后开始，排队时间单独记录；当前实现不承诺多个载荷并行。结果保存 generation/hash、二进制 stdout/stderr、准备/排队耗时、exec 确认到回收完成的 elapsed、终止原因与退出码、状态历史、cgroup 终态事件和 enforcement report。

## 超时与输出

JobSpec 的 `timeout`、`max_output_bytes` 为 `None` 时继承 snapshot；显式值只能收紧。timeout 必须为正且可由单调时钟表示，字节预算必须为正且适合当前地址空间。低层 `Launcher::execute_controlled` 也取 snapshot 与 control 限额的较小值，不能绕过策略上限。

非交互 Runtime 将 stdin 接到 `/dev/null`，stdout/stderr 接到父进程非阻塞管道，按二进制字节保留，两路合计不超过预算。交互 profile 必须提供单次使用的 `JobSpec.terminal=Some(TerminalIo)`，私有 PTY 合并输出到 result.stdout（stderr 为空），并提供同预算的实时镜像队列；读取镜像不会重置累计预算。没有配置输出限额时使用 16 MiB 的默认捕获预算。恰好达到预算仍可正常退出，只有额外读到字节才报告 `OutputLimit/125`。轮询每次读取有上界，持续输出不能饿死超时和取消检查。

超过期限或输出预算立即进入 kill/reap。主进程正常退出也清除残留后代，再读取当前已缓冲的数据；不等待继承管道的后代自愿关闭，不以读到 EOF 决定任务完成。stdout/stderr 独立保存，不提供两路之间的全局时间顺序。低层 `Launcher::execute` 在策略没有输出限额时保留原有继承 stdio 行为。

## 回收与嵌入契约

首选独占叶子的 `cgroup.kill`。Launcher 创建时启用并回读进程级 `PR_SET_CHILD_SUBREAPER`；非交互子进程在安装 seccomp 前以原始 `setpgid(0, 0)` 建立独立组，filter 拒绝载荷的 `setsid`/`setpgid`。交互子进程建立独立 session/控制 PTY，filter 仍拒绝 `setsid`，允许同 SID 内切换组；无 cgroup 时分别按固定 PGID 或整个私有 SID 回收，避免 job control 的后台组漏收。详见 [PTY 与信号](pty.md)。

父进程用 `waitid(WNOWAIT)` 观察 leader 的退出，保留其可等待身份以锚定 PID/PGID，先杀组，再扫描 `/proc`、核对 starttime 并回收本任务已被收养的后代，最后才 waitpid 回收 leader。优先使用 pidfd；外层 filter 拒绝 pidfd API 时，群杀及经身份验证的自有、未回收子进程数字 PID 回退仍可完成清理。不使用 `waitpid(-1)`，不抢收调用方其它孩子；`/proc` 必须与 Runtime 的 PID namespace 一致。

subreaper 设置保持到宿主进程结束，避免多个 launcher 的创建/销毁相互撤销。嵌入者必须维持独占 wait 契约，不得改用 SIGCHLD 自动回收、并发 waitpid 抢收本任务或改变其归属，且 Runtime 使用期间不得改变编译策略时的宿主 PGID。subreaper 的孤儿收养语义见 [Linux 手册](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html)。

显式 shutdown/正常 Drop 会停止活动与排队任务、等待 collector 和 launcher 结束；需诊断清理错误时使用返回 Result 的 shutdown。未确认回收的任务 ID 和 collector 故障会使 shutdown 返回 `ShutdownFailed`，即使对应 handle 已释放也不会丢失失败记录；已确认回收的 setup 失败或非零载荷退出不算 shutdown 故障。Drop 无法返回错误。Runtime 自身被 SIGKILL 等非正常杀死后的完整托管清理和 pidns 不在保证范围内。`no_cgroup` 降级继续如实审计 memory/pids 硬限制缺失；用户态超时、输出限制和进程组回收不能代替这两项硬限制。

## 退出码

| 原因 | 退出码 |
|---|---|
| `Exited { code }` | 原 code，包括 `/bin/false` 的 1 |
| `Signaled { signal }` | 128 + signal |
| `Timeout` | 124 |
| `OutputLimit`、内部错误、一般 setup 失败 | 125 |
| 策略拒绝、Unsupported、exec EACCES/EPERM | 126 |
| 可执行文件缺失 / exec ENOENT | 127 |
| `Killed`、`Revoked`、有 cgroup 事件证明的 `Oom` | 137 |

`TerminationReason` 一次保留 `CpuLimit`、`Denied` 等完整分类；当前实现没有 CPU 限额执行器或可靠的 syscall 拒绝事件源，不把任意 SIGXCPU/SIGSYS 猜成资源命中或策略拒绝。OOM 必须有独占 cgroup 的真实事件证明；明确的 Timeout/OutputLimit/Killed/Revoked 原因不被清理期间的 OOM 事件覆盖。

## Linux / macOS 公共执行契约

非交互 stdout/stderr 共用总字节预算。恰好达限允许成功；多一个字节即触发 OutputLimit。每轮读取有界以保留取消/超时响应，清理后排空尾部已有数据，尾部超限也必须影响终态。不保证跨流时间顺序。

`cleanup` 是统一的强类型结果：Linux 报告 `process_tree`，Mac 报告 `process_group`；`completed` 只确认所报告范围及文件系统资源清理。Mac 不伪造完整后代回收，仍保持 `reaped=false`。Controller 仅在清理确认后允许 forget，SDK 使用 `Result.cleanup_completed`，不按宿主平台另行猜测。旧结果缺少 cleanup 时 SDK 保留对 reaped 的读取。

非交互 CLI 收到 SIGINT/SIGTERM 时先转发，给予一秒宽限后再强制终止；SIGHUP 转发为 SIGTERM 并保留 CLI 退出码 129。排队取消不得启动 payload，不产生 Running/PID/输出，等待仍返回终态并释放已准备资源。相同退出原因由唯一映射确定退出码。

`tests/contracts/test_exec.py` 在真实 Linux musl 和原生 Mac 上执行同一套契约；平台分支仅用于系统路径、策略能力和清理范围。Linux clone/Ready-Go/cgroup/reaper 与 Mac sandbox-exec/helper/进程组清理保留各自实现。支持能力集不要求相同，拒绝不支持能力必须发生在 payload 启动前。CLI 审计、PTY 与平台能力探测仍有各自实现，不据此宣称所有平台功能完全相同。
