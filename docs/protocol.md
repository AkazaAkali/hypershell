# IPC 协议 proto=2（含 Linux Executor/进程池）

本文记录第一版 Rust/Python 共享协议及兼容扩展。机器可读的[请求 JSON Schema](protocol.schema.json)包含全部请求及示例。Rust 实现在 `hypershell-core::protocol` / `control`，CLI 只实现传输、认证与服务启动；ExecBackend 与 ZygoteBackend 共用同一个 Runtime 生命周期。Python `Sandbox` 与 `Executor` 使用包内 Runtime 的私有 stdio，见 [SDK](python-sdk.md)。

## 传输、认证与生命周期

```bash
hypershell serve --stdio
```

`serve` 必须指定 `--stdio`；可加 `--workspace PATH` 和 `--project PATH`。socket 监听服务及 `ps/inspect/kill` CLI 已移除，内部任务协议接口保留。

stdio 是父进程直接持有的私有 stdin/stdout 管道，不向其它进程转发。stdout 仅传帧；载荷 stdout/stderr 放在结果中。stdio EOF、协议致命错误、输出失败均结束此服务并 shutdown。SIGINT/SIGTERM 停止处理请求，经 Runtime 停止并回收运行/排队任务、清理 scratch/cgroup 后返回130/143；清理/设施错误优先返回125。读取半帧、空闲连接或写满响应管道均不阻碍信号退出。SIGKILL 的完整托管清理仍不保证。

当前 ExecBackend 的 launcher 串行执行；ZygoteBackend 按池的 worker 总量并发调度一次性 clone。`job.started` 表示已提交到 Runtime，可能仍在排队，不保证已执行用户任务。一次服务退出后所有 generation/job_id 和池失效，没有持久化或自动恢复。shutdown 先停止、回收运行和排队任务，再关闭模板池。
macOS 当前仅有 ExecBackend 命令执行，不公布 zygote/pool 能力。Workspace/broker/Unix FD/session 仍为设计准备，当前 schema/feature 未开放这些方法；首版 broker 将使用单独显式授予的私有 FD，不能将 stdio 控制端直接泄露给 Guard。

## 帧与请求公共字段

每帧是 **4字节无符号大端长度 + 该长度的 UTF-8 JSON**，没有换行分隔。长度含 JSON 的字节数，不含4字节头。合法范围1..8,388,608；零和超大长度在分配正文前拒绝。只有帧边界 EOF 是正常关闭，截断头/正文、无效 UTF-8/JSON 为 `invalid_frame`，尝试回一帧错误后关闭。编码器也限制大小，序列化失败不会输出半个帧。连接上的读写可以分片。

| 公共字段 | 类型 | 约定 |
|---|---|---|
| `id` | u64 整数 | 请求必需；每条响应原样回传，帧错误或无法辨认时为 null |
| `type` | 字符串 | 精确消息名；未知消息/字段和错误类型拒绝 |

u64 范围0..18,446,744,073,709,551,615；客户端须使用精确整数编码。每连接顺序处理，一请求一响应，无事件推送或多路复用。客户端应使用不同 id 做关联；重试不会去重或提供 exactly-once，尤其不能盲目重发 `job.run`。字段省略或 JSON null 对可选字段含义相同。JSON Schema 同时描述有效请求的数值与参数边界；部分语义校验在编译或 Runtime 步骤完成。

## 握手

首条请求必须为 `hello`，例如：

```json
{"id":1,"type":"hello","proto":2}
```

| 请求 | 字段 | 成功响应 |
|---|---|---|
| `hello` | `proto`: u32，当前须为2 | `hello_ok`: `proto=2`、`version`、`features`、`probe` |

`features` 从 `protocol.rs` 的请求声明派生，接口名和是否公布不再单独维护；`hello` 不公布，Linux 公布已实现的进程池请求，macOS 不公布进程池能力，`exec` 是执行能力标记而非请求方法。Controller 的穷尽匹配约束新增接口分发，测试检查 JSON Schema 方法名与声明同步。

`features` 在 Linux 上包含 `exec`、`zygote`、`policy.register`、`job.run`、`job.wait`、`job.kill`、`job.list`、`job.inspect`、`job.forget`、`policy.forget`、`pool.ensure`、`pool.drop`。表示已实现的接口，不保证当前主机可执行任意策略；`probe` 是服务启动时的真实 `ProbeReport`，每次准备仍核对实际执行条件。版本不匹配返回 `unsupported_version` 并关闭；未握手返回 `hello_required` 并关闭；握手完成后重复 hello 返回 `unexpected_hello`，连接可继续。

## 策略注册与释放

```json
{"id":2,"type":"policy.register","profile":"python-code"}
```

| 请求 | 字段 | 响应 |
|---|---|---|
| `policy.register` | 可选 `profile`: registry 名字；可选 `source`: 可信基线 TOML；两者互斥，均无时用 python-code | `policy_ok`: `generation`、`profile_hash`、`snapshot` |
| 同上 | 可选 `workspace`、`job_scratch`: 绝对路径；可选 `project`: 只能收紧的 TOML overlay 字符串，**不是文件路径** | 同上 |
| `policy.forget` | `generation`: u64 | `policy.forgotten`: `generation` |

服务持有一个持续分配 generation 的 PolicyCompiler，不反序列化客户端 snapshot，不接受手填 hash/generation 作为授权。成功编译才分配 generation；若生成的响应超出帧上限则不注册，已经分配的 generation 可留空洞。`policy_ok` 只证明逻辑编译成功，不表示安装隔离、具备执行能力或 Agent 兼容已认证。Hermes/OpenClaw 仍是占位；JiuwenSwarm 仅完成 CLI 帮助启动，非生产，其交互 profile 依然不能通过当前 IPC 捕获传输运行。

profile 继承、registry 信任与路径规则沿用 [Policy](policy.md)。IPC 的 `profile` 只接受 registry 名字；SDK 的显式 TOML 路径由客户端读取后作为 `source` 发送，不把路径当作 registry 名称。服务启动时发现的项目 overlay 始终存在；请求的 `project` 作为额外收紧层，不能撤回启动时的限制。`workspace` 默认服务启动目录或 CLI `--workspace`，home/uid 由服务环境固定，不接受客户端替换。显式 workspace/scratch 必须绝对；cwd/env 不能绕过已有策略权限。

自动 scratch 使用经过父路径检查的随机服务前缀，每次注册追加独立序号，不预先创建目录。编译后的 snapshot 将该根纳入 hash；同一 scratch/private generation 的并发提交会因目录独占而失败关闭。完成并清理后可以顺序复用该 generation；需要多个独立计划时分别注册策略，不在 job.run 时偷偷换根或 hash。

策略和任务各最多128个注册项。`policy.forget` 要求没有任何注册任务引用该 generation，包括已结束任务；先 `job.forget`。注册表满返回 `registry_full`，不创建执行资源。服务没有隐式淘汰未读取的结果。

## 提交、等待与管理

```json
{"id":3,"type":"job.run","generation":1,"argv":["/bin/echo","ok"],"timeout_ms":1000,"max_output_bytes":65536}
```

```json
{"id":4,"type":"job.wait","job_id":"2","timeout_ms":1000}
```

示例中的 generation/job_id 应替换为实际响应值，job_id 是不透明字符串，不能用 PID 代替。

| 请求 | 字段 | 响应与含义 |
|---|---|---|
| `job.run` | 必需 `generation`: u64；任务恰选一种：非空 `argv` 数组、`code` 字符串、绝对 `path`、`call` 字符串 | `job.started`: `job_id`、`generation`、`profile_hash`、实际 `enforcement` |
| 同上 | 可选 `cwd`: 路径、`env`: 字符串键值表、`stdin`: base64 字符串（解码后写入子进程 fd0，≤1MiB）、`timeout_ms`: 正u64毫秒、`max_output_bytes`: 正u64字节 | 可选限额只能收紧；不经过 shell 拼接 |
| 同上 | Python 任务可选 `pool`: registry profile 名称；`call` 可选 `args`: JSON 对象，默认空对象，其余任务不得带 `args` | 选择 ZygoteBackend，默认池键为 python-code；每个任务仍由其 generation 授权 |
| `job.wait` | `job_id`: 字符串；可选 `timeout_ms`: 0..1000，默认1000 | `job.pending`: `job_id`、`state`；或 `job.done`: `job_id`、`result` |
| `job.kill` | `job_id` | `job.killed`: `job_id`，仅确认停止请求；需再 wait 确认回收 |
| `job.inspect` | `job_id` | `job.info`: 下述任务摘要 |
| `job.list` | 无额外字段 | `job.list`: `jobs` 摘要数组 |
| `job.forget` | `job_id` | `job.forgotten`: `job_id`，仅允许确认 Reaped 的任务 |

输入 argv、cwd、env 使用 UTF-8 JSON 字符串；内嵌 NUL、无效可执行文件/工作目录或放宽策略限额由核心机制拒绝。原始非 UTF-8 argv 仅 CLI `run` 可用。任务输入默认 `/dev/null`；`stdin` 提供有限字节至 fd0（≤1MiB），Linux 命令和 Zygote 使用禁止写入、截断和扩容的密封 memfd，macOS 命令使用已删除路径的只读文件。各后端均保留 NUL 和非 UTF-8 字节，仍不提供交互终端。

Python `code` 可以为空字符串；`path` 必须为绝对 UTF-8 路径。`call` 形如 `package.module:qualified_function`，各段限 ASCII Python 标识符，`args` 按关键字传给函数。服务不接 Python callable、pickle 或持久化解释器状态。代码编译、文件读取和用户模块导入只在 clone 安装 namespace、no-new-privileges、可选 Landlock、seccomp 后执行；协议/安装失败退出125，不执行用户代码。函数返回值必须可编码为有限 JSON，编码到结果 stdout；导入/调用期间的 Python `print` 重定向到 stderr。用户异常或返回值不可 JSON 序列化按普通载荷失败返回 `job.done.result`，不是控制面错误。实际退出状态和回收由 Runtime/模板 wait 确认，不能用载荷 stdout 伪造。

Zygote 只支持非交互和清洁环境，并强制真实逐任务 cgroup；`no_cgroup` 降级不能替代。配置从可信 `LaunchPlan` 产生，通过完全 sealed 的 memfd 发送，序列化后的 `cwd`、环境、workspace 与任务 JSON 合计最多65,536字节；超过上限在执行前拒绝。namespace 始终必需，Landlock 默认 auto 且最高使用 ABI3。workspace/cwd/路径父目录只在安装约束后加入 clone 的模块搜索路径，不增加文件读取权限；默认 profile 不授予 workspace 读取，路径和用户模块需显式可信 profile。解释器固定 `/usr/bin/python3 -I -S`，不自动加载 SDK 应用的 virtualenv/site-packages。

`job.wait` 的预算只控制等待时间，pending 不取消任务，不替换执行 timeout。其它连接可以在等待期间 inspect/kill；控制层不持注册表锁等待。结果重复读取一致，直到显式 forget。一次性的 `ps`/`inspect`/`kill` CLI 会完成 socket 握手再发送相应请求，`--json` 输出完整响应；CLI kill 同样只确认请求。

所有 IPC 作业 stdout/stderr 合计至多 **1,048,576字节**，缺省取该上限与策略上限的较小值；显式请求超过 IPC 上限或放宽策略都拒绝。上限保护结果帧及长期注册表内存，不采用静默截断。达到预算后继续输出会按 Runtime OutputLimit 终止。

任务摘要字段为 `job_id`、`pid`（未启动为null）、`state`、`state_history`、`generation`、`profile_hash`、`reaped`，不复制大输出。状态是查询时的观察。`result` 使用当前 `JobResult` 的完整字段：

| 结果字段 | 类型/含义 |
|---|---|
| `id`、`pid` | Runtime 数字ID、可选载荷PID；关联请求仍使用外层 job_id |
| `generation`、`profile_hash` | 实际执行的不可变快照标识 |
| `reason`、`exit_code` | reason 是带 `kind` 的对象；退出码见 [Lifecycle](lifecycle.md) |
| `stdout`、`stderr` | 标准带填充 Base64 字符串，解码后保留任意二进制；空输出为 `""`，总输出上限按解码后字节计算 |
| `elapsed`、`preparation_duration`、`queue_duration` | `{secs: u64, nanos: u32}`；nanos小于1,000,000,000 |
| `max_output_bytes` | 实际执行字节预算 |
| `reaped`、`state_history` | 是否确认进程树回收及状态历史；Mac 进程组清理不声明 Reaped |
| `cleanup` | 两平台均返回 `{scope, completed}`；scope 为 `process_tree` 或 `process_group`，不能只凭 job.done 推断清理成功 |
| `cgroup_stats`、`enforcement` | 可选终态cgroup事件、实际内核编译/能力/降级/残留报告 |

stdout/stderr 仅在任务完成后返回，无实时流或跨流时间顺序。`job.started.enforcement` 和终态报告保留实际补偿、DegradeUsed、残留证据。[统一 AuditSink/CLI JSONL](audit.md) 覆盖 check/run，不向 proto=2 增加事件推送，也不向协议 stdout 混入日志；服务/SDK 保持既有结构化结果与降级诊断约定。

## 模板池

```json
{"id":5,"type":"pool.ensure","profile":"python-code","workers":2}
```

成功响应含实际进程身份，例如：

```json
{"id":5,"type":"pool.ready","profile":"python-code","workers":2,"template_pid":1234,"spare_pids":[1235,1236]}
```

| 请求 | 字段 | 成功响应 |
|---|---|---|
| `pool.ensure` | 可选 `profile`：registry 名称，默认 python-code；可选 `workers`：1..32，默认2 | `pool.ready`：`profile`、`workers`、`template_pid`、当前空闲 `spare_pids` |
| `pool.drop` | 可选 `profile`，默认 python-code | `pool.dropped`：`profile` |

`workers` 限制运行与空闲 clone 的总槽位。池内每个 clone 只执行一个任务，结束后退出，控制器按可用槽位补充全新 spare。`ensure` 设置实际池容量；运行中不能缩到 active 数以下。`spare_pids` 是该时刻的空闲进程，池繁忙时可少于 workers。池最多16个，名字最多128字节，限 ASCII 字母、数字与 `-_.`。IPC 还要求 profile 能从可信 registry 加载。池键负责选择模板，不能代替任务的编译 generation 或扩大权限；显式 source 策略同样逐任务编译。未事先 ensure 的 Python 任务会创建默认容量2的选定池。

`pool.drop` 幂等；池不存在也成功。仍被已准备、排队或运行任务引用时拒绝126，调用方先等待回收并释放任务。空闲池关闭会确认模板与全部 spare 已回收。协议保持 proto=2，客户端可从 hello features 确认是否支持这些扩展。

## 错误与后续处理

所有错误格式统一为 `id`（u64或null）、`type="error"`、`code`、`message`、`exit_code`。语义错误通常保持连接；握手致命错误和 invalid_frame 关闭连接。消息文字用于诊断，客户端按 code/exit_code 分支：
## 错误

Linux 实现 pool.ensure / pool.drop；macOS 不公布或执行进程池能力，相关请求失败关闭。未知请求返回 invalid_request（126）。结果中的 cleanup 是必需字段。

| code | 含义 |
|---|---|
| `unauthorized` | uid不符，126，关闭 |
| `invalid_frame` / `invalid_request` | 帧或请求格式/边界错误，126 |
| `hello_required` / `unsupported_version` / `unexpected_hello` | 握手状态或版本错误，126 |
| `policy_rejected` | 编译拒绝126；读取设施故障125 |
| `unknown_policy` / `unknown_job` | 不存在或已forget，126 |
| `registry_full` / `policy_in_use` / `job_not_reaped` | 容量或释放前提不满足，126 |
| `execution_failed` | Runtime错误，携核心125/126/127退出码 |

池忙、无效容量、配置过大与不支持的执行选项分别通过 `invalid_request` 或 `execution_failed` 返回实际126；模板设施/清理故障通过 `execution_failed` 返回125。载荷非零退出通过 `job.done.result` 表达，服务继续工作。协议错误的126不等于载荷退出126。socket服务不会因为某个客户端的坏帧或断线退出。session、审批、策略热更新与跨uid token认证仍未实现。
