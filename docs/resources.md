# P2 Linux 任务资源限额

CLI、Python `Sandbox` 和单次 `Executor` Worker 使用相同的资源限额规则。默认模式要求完整填写 Policy v1 的 `[resources]`。

## 资源管理模式

| `resources.mode` | 行为 |
|---|---|
| `"required"` 或省略 | HyperShell 通过 systemd 用户委托创建任务专用 cgroup v2，写入并读回配额。需要可用控制器和可写的 `cgroup.kill`。准备或安装失败时拒绝启动。 [cgroup 委托](cgroup-delegate.md) |
| `"external"` | 任务留在外层 cgroup，由部署方管理 CPU、内存、swap 和进程限额。适用于满足其他隔离要求的 cgroup v1 或 v2 环境。回收依赖私有 PID namespace，或[只读继承 `/proc`](policy.md#只读继承-proc)时的固定进程组。 |

外层模式必须显式填写 `wall_time`、`stdout_max` 和 `stderr_max`，对应的零值 `"0s"`、`"0B"` 和 `"0B"` 取消本字段的额外预算。Job 限额和 Runtime 捕获安全预算仍适用。`open_files_max` 可选，用于设置每进程 FD 限额。外层模式拒绝填写 CPU、内存、swap、PID 或磁盘配额，`runtime.required_controls` 也不能包含 `resources`。

从默认 profile 启用外层模式时，用下例的 `[resources]` 替换原表。

```toml
[resources]
mode = "external"
open_files_max = 256
wall_time = "5m"
stdout_max = "1MiB"
stderr_max = "1MiB"
```

外层资源归属见[审计记录](audit.md#资源归属)。需要读取指标文件时，可独立使用[只读授权](filesystem.md#namespace-文件系统视图)。

`external` 不核验外层配额是否已安装；cgroup v1/v2 均须由部署方实际启用相应控制器并配置限额。审计中的 `outer_limits_verified=false` 不代表外层没有限制，也不代表已经确认限制有效。

`devices_default = "deny"` 显式选择 `/dev/shm` 时，每个任务获得一个独立的 tmpfs。`external` 模式容量为 64 MiB，`required` 模式取 64 MiB 与 `memory_max` 中较小的值。容量按需使用，不预留内存。同一长驻任务的子进程共用该挂载，业务应及时释放对象。实际使用仍可能触及外层内存上限。

`devices_default = "all"` 按 IPC 或临时目录策略创建私有 `/dev/shm` 时，`external` 不传入内层 `memory_max` 作为 tmpfs 的 `size`。省略 `size` 使用内核默认容量（通常为物理内存的 50%），不是完全无限，也不是 Pod 的内存预算。共享内存的外层内存保护依赖有效的 memory controller 和限额；没有该控制时，不能假定任务受容器级内存上限保护。此行为不意味着所有 `external` 任务都会创建私有 `/dev/shm`。

后端探测的 `details.resource_mode` 表示当前检查采用 `required` 还是 `external`。`cgroup_writable` 始终保留实际探测结果；在 `external` 下，它为 `false` 不构成 cgroup 委派阻断，其他必需隔离能力仍须满足。不带 profile 的原始探测按 `required` 报告，不能代替按 profile 的准备检查。

## 字段与执行机制

| 字段 | 执行机制和作用域 |
|---|---|
| `cpu_max` | 每个任务 cgroup 的 `cpu.max`。周期固定为 100,000 微秒，配额为整数百分比乘以 1,000 微秒。100% 表示一个逻辑 CPU 的时间份额。 |
| `memory_max`、`swap_max` | 每个任务 cgroup 的 `memory.max` 和 `memory.swap.max`。正容量须能按内核内存页精确表示。swap 的 `0B` 禁用该任务的 swap。 |
| `pids_max` | 每个任务 cgroup 的 `pids.max`，计入任务进程、线程和该叶子中的隔离辅助进程。创建进程超过上限由内核拒绝。 |
| `open_files_max` | 子进程在执行前设置并读回相等的 soft/hard `RLIMIT_NOFILE`。限制随子进程继承，作用于每个进程可新分配的 FD 编号，现有 FD 仍按启动描述符清理规则处理。 |
| `wall_time` | 从受限任务获准执行起计量，超时终止并回收任务树。显式 Job 超时只允许等于或小于策略上限。 |
| `stdout_max`、`stderr_max` | 两路分别限制捕获字节，同时执行下文的合计预算。任何一个上限超出时报告输出超限并回收。 |
| `disk_max` | 已校验的声明仍为延期。磁盘限额的目标是受管 Workspace 或写时复制层的配额。普通共享授权目录没有任务专用的配额目标。 |

在 `required` 模式下，已有祖先 cgroup 和调用方的权限约束继续适用。宿主委托配置由部署方管理。

## 捕获输出预算

Linux 捕获的 stdout 和 stderr 默认共享 16 MiB 的合计预算。CLI `run --max-output-bytes N` 用正整数指定本次运行的合计字节数，可以调低或调高该默认值。策略的 `stdout_max` 和 `stderr_max` 仍独立生效。超出任一预算时以 `OutputLimit` 结束任务，CLI 退出码为 125。直接写入业务文件的内容不计入捕获预算。 [CLI 运行命令](cli.md#运行命令)

嵌入 Core 的调用方可通过 Job 的 `max_output_bytes` 设置合计预算。在 Core 中，若策略已声明合计上限，Job 参数只能取相同或更小的值。Python SDK 和 `serve --stdio` 受 [proto=3 请求上限](protocol.md)约束，显式传入的 `max_output_bytes` 最高为 1 MiB。

## 执行报告和验收

在 `required` 模式下，整组 `runtime.required_controls = ["resources"]` 仍会因 `resources.disk_max` 延期而拒绝执行，纯 Schema 校验仍接受该声明。准备报告中的 `cgroup_limits`、`open_files_max`、`resource_budget` 和 `disk_quota` 区分实装目标与延期项。执行结果中的 `resource_limits_installed` 记录任务启动是否已确认。

准备报告的 `open_files_max` 在计划设置进程 FD 限额时为数字。若 `external` 模式省略该限额，字段为 `null`，进程继续受继承的系统限额约束。执行后的 `resource_setup.installed_limits` 仅在确认工作负载启动且计划配置了该项限额时包含 `open_files_max`。

实际启用的策略限额进入 `policy_hash`。`disk_max` 作为完整声明只影响 `document_hash`。任务叶子的最终 OOM 与 PID 限额事件在回收时记录，内存 OOM 终止由实际事件识别。

Linux 资源验收应在控制器可用的普通用户委托会话中运行。检查控制文件回读、PID 限额命中、内存 OOM、FD 限额与清理，以及失败时的任务回收。执行步骤见 [cgroup 委托与限额](cgroup-delegate.md)。
