# JSONL 审计

核心 `audit::{AuditSink, JsonlSink, Context, AuditEvent}` 定义类型化元数据事件。CLI `check`、`check --probe-only` 和 `run` 使用同一格式。控制进程观察准备、安装和回收状态后写出日志。 `serve` 和 Python SDK 通过独立的 [proto=3](protocol.md) 传输任务结果。

## 输出与命令

```bash
# /trusted/logs 是预先存在且载荷不可写的目录。
work="$(mktemp -d)"
hypershell check --profile python-code --workspace "$work" --json --audit-log /trusted/logs/check.jsonl
hypershell check --probe-only --json --audit-log /trusted/logs/probe.jsonl
hypershell run --workspace "$work" --audit-log /trusted/logs/run.jsonl -- /bin/true
```

`--audit-log` 启用 JSONL 审计。默认关闭审计，CLI 直接通过 stdout 输出诊断报告或载荷字节，通过 stderr 输出载荷 stderr、警告及失败原因。`run` 的 `--audit-log` 须放在 `--` 之前，分隔符后的参数原样传给载荷。缺值、空值、重复选项或在其它子命令使用返回 2。路径支持平台原生编码。

日志的父目录必须存在。Windows 每次创建新文件，路径须尚未存在。Unix 将记录追加到文件末尾，使用 0600 创建新文件（umask 可进一步收紧），并保留已有文件的权限。Unix 使用 CLOEXEC、NONBLOCK、NOFOLLOW、NOCTTY，fstat 确认常规文件，内部 FD 至少为 3。拒绝末组件 symlink、FIFO、socket、设备、目录，以及与 stdout/stderr 同 inode 的目标。NOFOLLOW 只检查路径末组件。单个调用内记录保持顺序。并发命令应各用独立日志，因为 CLI 没有跨进程记录锁。追加前，调用者负责确保已有内容为以 LF 结尾的有效 JSONL。

## 信封

每行一个 JSON 对象，以 LF 结尾，`schema=1`。元数据先序列化为至多 64 KiB 的有界帧，再写入目的地；JSON 转义保证字段中的换行不能注入新记录。

| 字段 | 含义 |
|---|---|
| `timestamp_ms` | 编码记录时的 Unix 毫秒时间，表示观察/记录时间；不是内核事件发生时间 |
| `runtime_pid` | 产生该记录的 CLI/嵌入宿主 PID |
| `sequence` | 当前 sink 从 1 开始的连续序号；追加的新调用重新从 1 开始，不是全文件全局 ID |
| `scope` | CLI 使用 `run`、`policy_check`、`probe_only` |
| `profile`、`generation`、`document_hash`、`policy_hash` | 策略来源、注册编号、声明摘要与有效策略摘要。按阶段填充，未取得的值为 null |
| `job_id`、`pid` | 已知任务/子进程身份；未知时为 null |
| `event` | 下表事件名，保持 PascalCase |

不采集 argv/env/stdin 或捕获输出。记录可能包含策略/能力、cgroup 路径和准备/运行错误的诊断元数据；这不是匿名化日志。资源记录不包含载荷原始输出。PID 可复用、时钟可调整，排序应使用同一调用中的 sequence，不能把这些字段当作防伪凭证。

## 事件事实

| 事件 | 主要字段与触发条件 |
|---|---|
| `ProbeResult` | `probe` 为本次实际探测报告；不等于已安装隔离 |
| `PolicyApplied` | `preparation`、`limits`、编译/安装/执行布尔和可选 `error`。记录准备判定，包括拒绝 |
| `ExpansionApplied` | `entries`：Job 的 `add_read_only`/`add_read_write` 实际追加、且后端准备后仍保留的授权（`mode`、`path`），后端移除的授权（例如被 `windows.mxc` glob 拒绝规则覆盖）不计入。批准由调用方 Agent 负责，这里只记录路径。仅在准备成功且仍有追加授权时于 PolicyApplied 之前记录 |
| `SandboxStarted` | 只有 exec 握手确认后的 started PID 才可产生；`enforcement_installed=true` |
| `ResourceLimit` | `resource`、`limit`、`observed`。本期记录任务超时和捕获输出预算命中；`limit` 报实际命中的约束：流级 `stdout_max`/`stderr_max` 上限或 job 级 `max_output_bytes` 合计，取触发的那一个 |
| `SandboxExited` | `reason`、`exit_code`、`reaped`、`elapsed_ms`；这是 Runtime 终态结果，必须读 reaped 才能确认整个进程树已回收 |

`check` 真实准备并 discard 资源后记录策略结果，`policy_compiled=true`、`execution_policy_compiled` 如实表示是否编译成功；`enforcement_installed=false`、`workload_executed=false`，不会记录 Started/Exited。清理失败也如实保留已完成编译、报告 FailClosed。`--probe-only` 只记录 ProbeResult，不伪造不存在的策略。无效 TOML、策略加载失败或无法获得探测报告时没有足够事实，不保证 PolicyApplied。

启用审计时，`run` 在准备完成或拒绝后写 ProbeResult/PolicyApplied，准备成功的任务在记录写入后执行。写入失败时释放准备资源。Unix CLI 在观察到 exec 确认时将 Started 排队，主循环每次尝试有界非阻塞写入，信号转发、PTY 和 Runtime 等待可以继续。短命令也会补齐已确认的 Started。终态先排空待发 Started，再写资源事件、Exited，最后回放捕获输出。Exited 的 exit_code 为载荷或 Runtime 的结果。CLI 因 SIGINT/SIGTERM 返回 130/143 时，日志保留载荷本身的退出原因。

### 资源单位

| `resource` | `limit` 单位 | `observed` 单位/含义 |
|---|---|---|
| `timeout` | 任务超时以毫秒设置 | 命中证据是 Runtime Timeout 原因 |
| `output` | 合计字节预算 | 已保留的捕获字节，不是丢弃前的实际产出总量 |

记录运行时实际观察到的终止原因，普通信号和策略准备错误各有独立分类。

### 资源归属

使用 [外层资源模式](resources.md#资源管理模式) 时，`PolicyApplied` 的准备报告、`SandboxStarted` 和 SDK 执行详情记录 `resource_setup`。其中 `effective_owner = "external"` 表示配额由外层管理，`outer_limits_verified = false` 表示 HyperShell 未独立核验外层配额。受管模式继续报告任务 cgroup 的安装和回收结果。

## 失败和完整性边界

序列化、写入、flush 或目的地失败返回 125；执行前失败阻止 exec，执行中失败通过 Runtime shutdown 回收并恢复终端。CLI 自身 stderr 的背压/取消保留 130/143 语义；优先回收，不能保证堵塞或已断开的审计端仍收到完整终态。check 的审计/报告输出可被信号中断，错误不会在恢复 handler 后回到普通阻塞 stderr 重试。FD 完全耗尽或 stderr 不可用时，125 的诊断可能无法输出。

core sink 发生一次失败后即毒化，禁止后续记录接在损坏行后。CLI 目的地硬失败同样停止复用；错误后可能保留不完整末行，或缺少 Started/Exited，消费者须检测。flush 不等于 fsync，没有哈希链、签名、跨进程写锁或崩溃持久性保证。应使用载荷不可写的存储；已有同 uid/host 元数据残留不会因日志而消除。不提供 supervisor 的 SyscallDenied、broker 的 NestedBrokerRequest 或 Landlock ABI7 audit 扩展。

## 受管代理结果

Rust 代理的透传事件以 `method="CONNECT"` 和空 `url_path` 表示隧道。策略拒绝时，`target_ip` 在解析成功后记录解析地址；握手检查失败时记录策略允许的候选地址；成功连接后记录实际对端。允许事件的状态码为 200，受 `audit.record_allowed` 控制。拒绝事件的 `status_code` 为 0，不能用它推断客户端收到的 HTTP 状态。

确认隧道前，策略拒绝返回 403，DNS 解析失败返回 502。发送 200 后若可见 SNI 不匹配、域名目标缺少 SNI 或携带 ECH 扩展（含 GREASE，均记为 `sni_mismatch`）、读取超时（`connection_timeout`）或上游连接失败，代理记录原因并断开，不再发送 HTTP 错误响应。透传无法记录隧道内的请求路径或响应码。


## 每次调用的资源限额

Linux 的 cgroup_limits 和 Windows 的 resource_budget.resources 记录实际限额，参与 policy_hash。内存、CPU 和进程数触限不产生 ResourceLimit 审计事件。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
