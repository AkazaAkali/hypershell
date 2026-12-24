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

加载 profile 后，`run` 和 `check` 按下表决定输出。升级前不传路径就没有文件。升级后省略路径也可能落盘，Linux `run` 还可能启用 Seccomp Notify。旧脚本若依赖指定路径强制记录，须确认 `audit.enabled=true`。

| 启动条件 | 主日志 | 入口拒绝的结构化详情 | Linux `run` 拒绝明细 |
|---|---|---|---|
| `enabled=false`，包括指定路径 | 无 | 无 | 无 |
| `enabled=true, record_denied=false` | 有 | 无 | 无 |
| 两项开启且指定 `--no-seccomp-notify` | 有 | 有 | 无 |
| 两项开启 | 有 | 有 | 默认尝试启用，首条命中后创建 |

`check` 不启动监听器。`check --probe-only` 不读 profile，仅在指定日志路径时输出探测事件。profile 加载失败时不预建文件。六个开关的适用范围见[审计配置](policy.md#审计配置)。

策略报告中的 `deferred.audit="deferred"` 和 Linux 探测报告中的 `controls.audit="unsupported"` 表示当前无法将审计作为后端强制控制。CLI 仍可按 profile 记录日志。将 `audit` 列入 `runtime.required_controls` 会拒绝执行。

### 默认目录

每次调用在下列目录下独立新建 `run-<进程号>-<时间戳>/audit.jsonl`。Linux 拒绝明细使用同目录的 `diagnostics.jsonl`。Unix 新目录权限为 0700，文件为 0600，umask 可进一步收紧。

| 运行环境 | 目录 |
|---|---|
| Linux 普通用户 | 绝对路径 `$XDG_STATE_HOME/hypershell/logs`，未设或为相对路径时用 `$HOME/.local/state/hypershell/logs` |
| Linux root | 管理员预建的 `/var/log/hypershell`，不从环境变量选择路径 |
| macOS | `$HOME/Library/Logs/HyperShell` |
| Windows | `%LOCALAPPDATA%\HyperShell\Logs` |

默认目录与载荷可写授权重叠、路径不可信或无法确定时，尝试向 stderr 输出，不在当前工作目录另建日志。

### 显式路径

`--audit-log PATH` 选择主文件。请提前创建受信任、载荷不可写的父目录。参数须在 `--` 前，缺值、空值、重复使用均返回 2。Windows 每次创建新文件，路径须尚未存在。Unix 将记录追加到文件末尾，使用 0600 创建新文件（umask 可进一步收紧），并保留已有文件的权限。Unix 使用 CLOEXEC、NONBLOCK、NOFOLLOW、NOCTTY，fstat 确认常规文件，内部 FD 至少为 3。拒绝末组件 symlink、FIFO、socket、设备、目录，以及与 stdout/stderr 同 inode 的目标。NOFOLLOW 只检查路径末组件。单个调用内记录保持顺序。并发命令应各用独立日志，因为 CLI 没有跨进程记录锁。追加前，调用者负责确保已有内容为以 LF 结尾的有效 JSONL。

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

启用审计时，`run` 在准备完成或拒绝后写 ProbeResult/PolicyApplied，准备成功后执行任务。Unix CLI 在观察到 exec 确认时将 Started 排队，主循环每次尝试有界非阻塞写入，信号转发、PTY 和 Runtime 等待可以继续。短命令也会补齐已确认的 Started。终态先排空待发 Started，再写资源事件、Exited，最后回放捕获输出。Exited 的 exit_code 为载荷或 Runtime 的结果。CLI 因 SIGINT/SIGTERM 返回 130/143 时，日志保留载荷本身的退出原因。

### 资源单位

| `resource` | `limit` 单位 | `observed` 单位/含义 |
|---|---|---|
| `timeout` | 任务超时以毫秒设置 | 命中证据是 Runtime Timeout 原因 |
| `output` | 合计字节预算 | 已保留的捕获字节，不是丢弃前的实际产出总量 |

记录运行时实际观察到的终止原因，普通信号和策略准备错误各有独立分类。

### 资源归属

使用 [外层资源模式](resources.md#资源管理模式) 时，`PolicyApplied` 的准备报告、`SandboxStarted` 和 SDK 执行详情记录 `resource_setup`。其中 `effective_owner = "external"` 表示配额由外层管理，`outer_limits_verified = false` 表示 HyperShell 未独立核验外层配额。受管模式继续报告任务 cgroup 的安装和回收结果。

## 失败和完整性边界

- 主日志和明细独立降级。普通创建、写入或刷新失败时，首次告警并尝试把当前整行及后续事件写到 stderr。任务继续，业务输出和退出码沿用原逻辑。显式非法目标仍会拒绝启动，业务 I/O 错误、策略拒绝和监听器故障保持原处理。
- 临时故障至少间隔 1 秒，有新事件才重试。恢复后提示一次，沿用原序号，不回放旧记录。半行、刷新结果不明或目标身份变化时停止使用该文件。本次调用无法确定安全默认路径时不再选址。
- stderr 可能混有载荷错误输出。阻塞、不可用或与 stdout 共用目标时可能丢失降级记录，Windows 不向管道执行阻塞式降级。退出码为 0 不能证明审计完整。取消仍按 SIGINT/SIGTERM 返回 130/143。
- 发生降级时，主日志和拒绝明细分别尝试向 stderr 输出 `audit fallback` 和 `diagnostics fallback` 汇总。`records` 为尝试转写的行数，`undelivered` 为其中未成功交付的行数。一行可汇总多次拒绝，核对拒绝次数请按 `data.count` 求和。
- 按编码后的字节数限制单行大小，包含末尾换行。主日志超过 64 KiB 时先省略附加详情。仍超限时，自动选址会告警并跳过该条，序号留下缺口，显式路径保留编码失败处理。

`redact_secrets=true` 时，主日志、明细和降级副本共用编码规则。文本值出现 `password=`、`passwd=`、`token=`、`Cookie:`、`Authorization:` 等标记时，将该值中标记后的内容替换为 `***`，不区分大小写。无标记的字符串可能无法识别。关闭脱敏不增加采集内容。业务自己的 stdout、stderr 和检查报告不经过审计脱敏。

core sink 发生一次失败后即毒化，禁止后续记录接在损坏行后。CLI 目的地硬失败同样停止复用；错误后可能保留不完整末行，或缺少 Started/Exited，消费者须检测。flush 不等于 fsync，没有哈希链、签名、跨进程写锁或崩溃持久性保证。应使用载荷不可写的存储；已有同 uid/host 元数据残留不会因日志而消除。不提供 supervisor 的 SyscallDenied、broker 的 NestedBrokerRequest 或 Landlock ABI7 audit 扩展。

## Linux 运行时拒绝审计

Linux `run` 在 `audit.enabled` 和 `audit.record_denied` 均为 `true` 时默认尝试使用 Seccomp Notify。若内核无法安装带监听器的过滤器，HyperShell 必须成功安装原有过滤器才能启动任务。只关闭 `record_denied` 时，主日志仍记录任务状态和入口错误，`error` 可能包含规则来源及下标，`audit_detail` 不再附加结构化入口拒绝详情。

> **启用前请注意任务中断风险。** Seccomp Notify 是 Linux 的系统调用通知机制。命中下表中指定拒绝规则时，内核暂停发起调用的线程，等待 HyperShell 的 `hs-denials` 监听线程应答 `EPERM`。切换到 Notify 后，监听器交接失败会阻止任务启动。运行中监听线程异常退出，或有待应答请求且约 250 毫秒没有处理进展时，HyperShell 会终止并回收当前任务。250 毫秒是故障检测窗口，任务退出还需要时间。

**定时信号可能改变错误码。** 例如，程序只捕获 `PermissionError` 时，定时信号打断等待可能使它收到 `InterruptedError` 并退出。操作仍被阻止。HyperShell 在安装时探测内核能力，优先同时使用 `RESTART_BEFORE_RECV`（通知被接收前重启被打断的调用）和 `WAIT_KILLABLE_RECV`（接收后等待应答时忽略非致命信号）。仅支持后者或两者都不支持时，程序仍可能收到 `EINTR`。HyperShell 不修改程序的信号处理方式。

启动时加 `--no-seccomp-notify` 可保留主审计和原有内核直接拒绝，但不再生成这些调用的拒绝明细。运行中无法切换。

主日志仍使用上述六类事件。可选的 `audit_detail` 补充入口拒绝来源和规则下标（从零开始）、文件授权摘要、输出超限来源、准备和排队耗时及清理结果。输出限制同时命中多个边界时，来源可为空。若附加字段导致单行超限，优先写原事件。

`SandboxStarted` 和 `SandboxExited` 的 `audit_detail.seccomp_notify` 中，`requested=true` 仅表示启动时未传 `--no-seccomp-notify`。`active=true` 表示监听器已成功启动，不能据此判断明细已落盘。传入该参数时，`requested=false`、`active=false`、`error=null`。仅关闭 `record_denied` 时，`requested=true`、`active=false`、`error="disabled by audit policy"`。

在 `PolicyApplied` 中，`audit_detail.filesystem` 汇总隔离方式、目录授权、别名、屏蔽和缺失路径数量。Landlock 状态和版本见同一事件的 `preparation.details` 中的 `landlock_enabled`、`observed_abi` 和 `enforced_abi`。继承进程视图时，会话信息见 `preparation.details.process_cleanup.session`。

以下操作仅在原过滤器已判定返回 `EPERM` 时才交给监听器。允许规则、其它错误码和终止动作保持原样。

| 类别 | 系统调用 |
|---|---|
| 会话与进程组 | setsid、setpgid |
| 信号 | kill、tkill、tgkill、rt_sigqueueinfo、rt_tgsigqueueinfo、pidfd_send_signal |
| 调度与限制 | sched_setparam、sched_setscheduler、sched_setaffinity、sched_setattr、prlimit64、setpriority、ioprio_set |
| 套接字 | socket、socketpair |

每次启动使用独立、受信且载荷不可写的日志目录。写入线程收到首条明细时，才在主日志旁以 0600 新建 `diagnostics.jsonl`。没有明细时不创建空文件，已有同名文件不追加也不覆盖。通过 `runtime_pid`、`job_id`、`policy_hash` 关联两路，序号分别计算。`decision` 的 `data` 记录 TID、可取得的 PID 和进程名、入口、系统调用、规则类别、目标参数和应答结果。进程名可能缺失或被进程自行更改。仅 `reply_status=sent` 表示内核接受了拒绝应答，不能由此推断程序如何处理该错误。

`process_name` 是发起方名称，`target_process_name` 是可选的目标程序名。例如 Python 对 Bash 子进程调用 `setpgid` 被拒时，前者可为 `python3`，后者为 `bash`，`target.pid` 仍保留调用方传入的值。

- `setsid`、`setpgid(0, …)` 等按调用语义指向自身时，复用发起方名称。
- 指定正 PID 或 TID 时，监听线程在应答前从调用方的进程视图读取目标可执行文件名，以区分同一 PID 在 `exec` 前后的程序。即使重复记录被归并，每次这类拒绝仍会多一次 `readlink`。名称仅用于诊断，不参与策略判断。
- 目标是进程组、用户、文件描述符或套接字时，省略该字段。读取失败时也省略，不用外层同号 PID 代替。

首次命中立即入队。每 5 秒按线程、可取得的发起方和目标程序名、调用和目标归并，重复项的 `count` 只含新增次数。每个窗口保留 256 组，额外目标只计入 `overflow`，它已包含在 `sent` 和相应的 `count` 中。每次应答后立即计数，即使汇总尚未写入。退出时核对 `sent`、`written`、`unwritten`，另查 `cancelled`、`failed` 和 `error`。队列上限 512 条，明细单行最多 4 KiB。磁盘写入、轮转和脱敏均在写线程完成。汇总可减少写入量，每次拒绝仍需应答。

### 轮转与对账

- 仅轮转拒绝明细。每卷上限为 32 MiB，写入时无需预留整卷空间。下一行将使文件超限时，先将当前卷改名为 `diagnostics.<首序号>-<末序号>.jsonl`，再排他创建新卷。连续编号，不覆盖同名文件。读取器需读完旧句柄，按序号续读已封卷及当前卷，并检查重复与缺口。
- 默认根目录下多次运行共享 96 MiB 明细预算。在写文件从 4 KiB 起按倍数计入额度，最多 32 MiB。需要扩容时优先回收最早停止写入且可确认归属的明细，额度被占用或无法安全回收时降级。
- 显式路径只回收本次运行的旧明细，保留当前卷和最多两卷历史。每次启动使用独立目录时，各次明细合计可能超过 96 MiB。主日志不轮转、不自动删除。主日志、目录、读取器仍持有的旧文件和外部副本另计，部署方需管理总磁盘空间。
- 使用显式路径时，外部程序可移走已封卷的历史明细。清理时若历史卷已不存在且能确认父目录未变，HyperShell 会跳过该卷并继续写入，不计入 `pruned_bytes`。请勿移走正在写入的 `diagnostics.jsonl`。
- 文件系统报告总块数为 0（如 `tmpfs size=0`）时，仍按上述限额写入。实际写入遇到空间不足时，尝试将拒绝明细输出到 stderr。
- 退出时用 `sent = written + unwritten` 对账。按落盘记录的 `data.count` 求和，不按行数统计。`fallback_written` 是 `unwritten` 中已写到 stderr 的拒绝次数。`rotations` 和 `pruned_bytes` 分别统计轮转次数和本次清理的字节数，已清理的记录仍计入累计写入量。
- 明细单行超过 4 KiB 时跳过该条，继续处理后续记录。对应拒绝次数计入 `unwritten`，`error` 只保留首次异常。
- 确认当前卷被替换或长度异常时，本次运行停止使用该文件，后续明细尝试写入 stderr。历史卷校验失败时保留文件，不计入已释放额度。
- 退出时最多等待写线程 100 ms。默认目录下，收尾时仅在写入成功且需要复用额外额度时保留共享额度锁，写入失败立即释放。扫描用完等待时间的三分之二时停止核算，尝试将剩余明细写入 stderr。
- 序号在出队后分配，序号连续也可能有队列丢失。`flush_complete=false` 表示尚未确认写线程完成，此时计数可能不完整，不能直接将 `unwritten` 判为丢失。两路均无法输出时可能看不到汇总。

外层拦截、文件挂载拒绝、未选中的系统调用及网关连接决策均不在该明细的覆盖范围。

## 受管代理结果

Rust 代理的透传事件以 `method="CONNECT"` 和空 `url_path` 表示隧道。策略拒绝时，`target_ip` 在解析成功后记录解析地址；握手检查失败时记录策略允许的候选地址；成功连接后记录实际对端。允许事件的状态码为 200，受 `audit.record_allowed` 控制。拒绝事件的 `status_code` 为 0，不能用它推断客户端收到的 HTTP 状态。

确认隧道前，策略拒绝返回 403，DNS 解析失败返回 502。发送 200 后若可见 SNI 不匹配、域名目标缺少 SNI 或携带 ECH 扩展（含 GREASE，均记为 `sni_mismatch`）、读取超时（`connection_timeout`）或上游连接失败，代理记录原因并断开，不再发送 HTTP 错误响应。透传无法记录隧道内的请求路径或响应码。


## 每次调用的资源限额

Linux 的 cgroup_limits 和 Windows 的 resource_budget.resources 记录实际限额，参与 policy_hash。内存、CPU 和进程数触限不产生 ResourceLimit 审计事件。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
