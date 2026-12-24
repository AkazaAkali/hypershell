# 任务生命周期与退出码

CLI、serve 和 Python SDK 共用 Core 的 `Runtime`。应用创建本机后端并注入 `BackendRegistry`，从完整 v1 声明取得任务的不可变策略约束。后端为单次任务生成准备句柄并拥有其资源。IPC 约定见 [proto=3 协议](protocol.md)。

## 准备、启动和回收

1. Core 按最低边界、能力和必需控制选择后端。后端准备成功后返回 `PreparedJob`、准备报告和本次 `policy_hash`。
2. `PreparedJob::discard` 释放尚未执行的准备资源。检查命令和因审计错误无法继续启动的任务使用此路径。普通日志写入失败时，CLI [尝试向 stderr 输出](audit.md#失败和完整性边界)，任务继续执行。
3. `Runtime::execute` 消费准备句柄并返回任务句柄。后端安装约束并确认 exec 后发布启动状态。准备成功和已排队均不能作为执行证据。
4. `wait` 的时间参数只限制本次等待。执行超时由 Job 参数控制。 `terminate` 请求停止后，调用方通过结果核对回收。 `shutdown` 停止活动和排队任务，确认清理并报告无法确认的任务。

默认 Linux profile 使用私有 PID namespace 与 PID 1 回收，并结合任务 cgroup 和已核验的宿主进程身份完成清理。macOS 后端的机制范围为 `process_group`，对无法落实的 v1 隔离要求在准备阶段拒绝。

采用外层资源模式并[只读继承外层 `/proc`](policy.md#只读继承-proc)时，只支持非交互任务。准备报告中的 `process_cleanup` 区分以下两种回收方式。

- `fixed-process-group` 为默认方式。保持启动器的会话，按固定进程组回收。部署方应确保同一会话中的其他进程不会主动加入该组。
- `task-subreaper` 仅在最终策略允许 `setsid` 或 `setpgid` 时使用。每个任务有一个独立的监督进程和会话，仍继承 PID 视图。监督进程回收业务根和收养的后代，不接管其他任务或日志进程。启动审计记录实际业务根 PID。监督进程依赖可读的 `/proc/thread-self/children`，缺少支持时启动失败。

监督进程异常退出或无法确认回收完成时返回错误。若监督进程被强杀，已经另建会话的后代可能残留，最终清理由外层容器的生命周期管理承担。

Linux 结果中的 `cleanup.scope` 为 `process_tree`。`cleanup.completed` 说明后端是否确认了所报告范围的清理。 `reaped` 证明整个进程树回收。CLI 捕获任务在完成清理后回放 stdout/stderr，Linux 分别执行策略的两路上限，并同时保留合计预算。SIGINT 和 SIGTERM 先转发到拥有的任务，再以停止请求兜底。 [Linux 资源限额](resources.md)

## 退出码

| 原因 | 退出码 |
|---|---|
| `Exited { code }` | 载荷原退出码 |
| `Signaled { signal }` | 128 + 信号 |
| `Timeout` | 124 |
| `OutputLimit`、内部错误、一般 setup 失败 | 125 |
| 策略拒绝、后端不支持、exec 权限拒绝 | 126 |
| 可执行文件缺失 | 127 |
| `Killed` 或 `Revoked` | 137 |

验证入口见 [CLI](cli.md)与[部署准备](deployment.md)。
