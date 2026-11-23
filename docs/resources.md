# P2 Linux 任务资源限额

Policy v1 的 `[resources]` 继续要求完整填写。Linux Process 在当前 WSL2 阶段启用下列限额。CLI、Python `Sandbox` 和单次 `Executor` Worker 共用此执行合同。

| 字段 | 执行机制和作用域 |
|---|---|
| `cpu_max` | 每个任务 cgroup 的 `cpu.max`。周期固定为 100,000 微秒，配额为整数百分比乘以 1,000 微秒。100% 表示一个逻辑 CPU 的时间份额。 |
| `memory_max`、`swap_max` | 每个任务 cgroup 的 `memory.max` 和 `memory.swap.max`。正容量须能按内核内存页精确表示。swap 的 `0B` 禁用该任务的 swap。 |
| `pids_max` | 每个任务 cgroup 的 `pids.max`，计入任务进程、线程和该叶子中的隔离辅助进程。创建进程超过上限由内核拒绝。 |
| `open_files_max` | 子进程在执行前设置并读回相等的 soft/hard `RLIMIT_NOFILE`。限制随子进程继承，作用于每个进程可新分配的 FD 编号，现有 FD 仍按启动描述符清理规则处理。 |
| `wall_time` | 从受限任务获准执行起计量，超时终止并回收任务树。显式 Job 超时只允许等于或小于策略上限。 |
| `stdout_max`、`stderr_max` | 两路分别限制捕获字节。Job 的 `max_output_bytes` 另设 stdout 与 stderr 的合计上限。任何一个上限超出时报告输出超限并回收。 |
| `disk_max` | 已校验的声明仍为延期。磁盘限额的目标是受管 Workspace 或写时复制层的配额。普通共享授权目录没有任务专用的配额目标。 |

Linux 通过实际的 systemd 用户委托创建任务专用 cgroup，写入并回读各项限制。可用控制器、精确数值、权限或子进程安装不满足时，任务会在执行前失败。已有祖先 cgroup 和调用方的权限约束继续适用。Runtime 不修改宿主委托配置。 [cgroup 委托](cgroup-delegate.md)

已启用的策略值对所有 Linux v1 任务生效。整组 `runtime.required_controls = ["resources"]` 仍会因 `resources.disk_max` 延期而拒绝执行。纯 Schema 校验仍接受该声明。准备报告中的 `cgroup_limits`、`open_files_max`、`resource_budget` 和 `disk_quota` 区分实装目标与延期项。执行结果中的 `resource_limits_installed` 记录任务启动是否已确认。

实际启用的策略限额进入 `policy_hash`。`disk_max` 作为完整声明只影响 `document_hash`。任务叶子的最终 OOM 与 PID 限额事件在回收时记录，内存 OOM 终止由实际事件识别。

当前验收目标为 openEuler 24.03 x86_64 WSL2 的普通用户委托会话。其他 Linux 发行版和架构运行证据及 macOS 原生开发和验证另行补充。

本轮 Rust 工作区测试 278 项通过。UID 1000 委托会话完成 cgroup 和 FD 专项，验证了控制文件回读、PID 限额命中、内存 OOM、FD 继承与耗尽、失败关闭和任务回收。独立 CLI/SDK 契约 27 项通过、1 项 macOS 用例跳过，隔离验收 11 项通过。Python SDK 全量测试 558 项通过、2 项 macOS 用例跳过。
