# JSONL 审计

核心 `audit::{AuditSink, JsonlSink, Context, AuditEvent}` 定义类型化元数据事件。CLI `check`、`check --probe-only`、`run` 使用统一格式；没有在 child、launcher 握手或信号处理器内写日志。不修改 `serve`/Python SDK 的 proto=2，不向协议 stdout 混入审计，也不实现事件订阅。嵌入者可实现 AuditSink；调用者负责根据实际机制结果提交事件。

## 输出与命令

```bash
# /trusted/logs 是预先存在且载荷不可写的目录。
hypershell check --profile python-code --json --audit-log /trusted/logs/check.jsonl
hypershell check --probe-only --json --audit-log /trusted/logs/probe.jsonl
hypershell run --audit-log /trusted/logs/run.jsonl -- /bin/true
```

省略 `--audit-log` 时写 stderr；stdout 继续保留诊断报告或载荷字节。stderr 也可能包含警告、载荷 stderr、基础设施诊断和终止原因，整体不保证是纯 JSONL。显式文件只接收审计；交互 Guard 可用文件避免 JSON 干扰终端。`--audit-log` 必须在 run 的 `--` 之前；之后仍是载荷原始参数。缺值、空值、重复选项或在其它子命令使用返回 2。路径保留原生字节，不要求 UTF-8。

文件追加而不截断，父目录必须存在。新文件以 0600 创建（umask 可进一步收紧），不改既有文件权限。使用 CLOEXEC、NONBLOCK、NOFOLLOW、NOCTTY，fstat 确认常规文件，内部 FD 至少为 3；拒绝末组件 symlink、FIFO、socket、设备、目录，以及与 stdout/stderr 同 inode 的目标。NOFOLLOW 不保证路径所有祖先都无 symlink；日志路径由调用者选择。单个调用内记录保持顺序；并发命令应各用独立日志，未实现跨进程 record 锁。既有内容应是以 LF 结束的有效 JSONL，不验证/修复已有历史。

## 信封

每行一个 JSON 对象，以 LF 结尾，`schema=1`。元数据先序列化为至多 64 KiB 的有界帧，再写入目的地；JSON 转义保证字段中的换行不能注入新记录。

| 字段 | 含义 |
|---|---|
| `timestamp_ms` | 编码记录时的 Unix 毫秒时间，表示观察/记录时间；不是内核事件发生时间 |
| `runtime_pid` | 产生该记录的 CLI/嵌入宿主 PID |
| `sequence` | 当前 sink 从 1 开始的连续序号；追加的新调用重新从 1 开始，不是全文件全局 ID |
| `scope` | CLI 使用 `run`、`policy_check`、`probe_only` |
| `profile`、`generation`、`profile_hash` | 不可变策略身份；没有策略时为 null |
| `job_id`、`pid` | 已知任务/子进程身份；未知时为 null |
| `event` | 下表事件名，保持 PascalCase |

不采集 argv/env/stdin 或捕获输出。记录可能包含策略/能力、cgroup 路径和准备/运行错误的诊断元数据；这不是匿名化日志。资源记录不包含载荷原始输出。PID 可复用、时钟可调整，排序应使用同一调用中的 sequence，不能把这些字段当作防伪凭证。

## 事件事实

| 事件 | 主要字段与触发条件 |
|---|---|
| `ProbeResult` | `probe` 为本次实际探测报告；不等于已安装隔离 |
| `PolicyApplied` | `assessment`、`limits`、编译/安装/执行布尔、可选 `error`；记录有效 snapshot 的准备判定，包括拒绝 |
| `SandboxStarted` | 只有 exec 握手确认后的 started PID 才可产生；`enforcement_installed=true` |
| `ResourceLimit` | `resource`、`limit`、`observed`；仅在用户态限额原因或独占 cgroup 计数提供证据时产生 |
| `SandboxExited` | `reason`、`exit_code`、`reaped`、`elapsed_ms`；这是 Runtime 终态结果，必须读 reaped 才能确认整个进程树已回收 |
| `DegradeUsed` | 顶层 `degradation`、`reason` 保留既有格式；只有实际消耗显式降级授权才产生 |
| `ResidualRisks` | `risks` 保留现有已知残留的结构化输出 |

`check` 真实准备并 discard 资源后记录策略结果，`policy_compiled=true`、`execution_policy_compiled` 如实表示是否编译成功；`enforcement_installed=false`、`workload_executed=false`，不会记录 Started/Exited。清理失败也如实保留已完成编译、报告 FailClosed。`--probe-only` 只记录 ProbeResult，不伪造不存在的策略。无效 TOML、策略加载失败或无法获得探测报告时没有足够事实，不保证 PolicyApplied。

`run` 在准备完成或拒绝后写 ProbeResult/PolicyApplied，成功准备后的记录全部成功交付才 execute；记录失败显式 discard。Started 在 CLI 观察到 exec 确认时排队，主循环每次尝试有界非阻塞写入，背压不会阻止信号转发、PTY 和 Runtime 等待。短命令也会补齐真实 Started；仅 fork 出 PID 但 exec 失败的任务不会伪造 Started。终态先排空待发 Started，再写资源事件、Exited，最后回放捕获输出。Exited 的 exit_code 为载荷/Runtime 结果；wrapper 的 SIGINT/SIGTERM 返回 130/143，不覆盖日志中真实载荷的退出原因。

### 资源单位

| `resource` | `limit` 单位 | `observed` 单位/含义 |
|---|---|---|
| `timeout` | 策略毫秒 | null；命中证据是 Runtime Timeout 原因 |
| `output` | 合计字节预算 | 已保留的捕获字节，不是丢弃前的实际产出总量 |
| `memory` | 策略内存字节 | `max(memory.events:oom, oom_kill)` 计数，不是峰值内存字节 |
| `pids` | 策略最大进程数 | `pids.events:max` 计数，不是当时进程数 |

pids 被拒后载荷可能自行处理并正常退出，仍记录命中；memory OOM 计数也可能增长而未 kill。任意 SIGKILL/SIGXCPU/SIGSYS 不会被猜成 OOM/CPU/策略拒绝，没有可靠来源的 SyscallDenied 不伪造。显式 kill/revoke、超时与输出等原因保持 Runtime 原约定。

## 失败和完整性边界

序列化、写入、flush 或目的地失败返回 125；执行前失败阻止 exec，执行中失败通过 Runtime shutdown 回收并恢复终端。对 stderr 的背压/取消保留 CLI 的 130/143 语义；优先回收，不能保证堵塞或已断开的审计端仍收到完整终态。check 的审计/报告输出可被信号中断，错误不会在恢复 handler 后回到普通阻塞 stderr 重试。FD 完全耗尽或 stderr 不可用时，125 的诊断可能无法输出。

core sink 发生一次失败后即毒化，禁止后续记录接在损坏行后。CLI 目的地硬失败同样停止复用；错误后可能保留不完整末行，或缺少 Started/Exited，消费者须检测。flush 不等于 fsync，没有哈希链、签名、跨进程写锁或崩溃持久性保证。应使用载荷不可写的存储；已有同 uid/host 元数据残留不会因日志而消除。不提供 supervisor 的 SyscallDenied、broker 的 NestedBrokerRequest 或 Landlock ABI7 audit 扩展。
