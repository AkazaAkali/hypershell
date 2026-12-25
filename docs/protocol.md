# IPC 协议 proto=3

[请求 JSON Schema](protocol.schema.json) 描述传输字段。Rust 控制面负责策略注册、任务准备和生命周期。CLI 通过 `hypershell serve --stdio` 装配本机后端。[Python SDK](python-sdk.md) 启动包内 Runtime 并独占其 stdio。

## 传输与握手

每帧为 4 字节无符号大端长度及该长度的 UTF-8 JSON，范围 1 至 8,388,608 字节。请求含 `id`（u64）和 `type`（字符串），响应原样回传 `id`。服务按请求顺序逐一响应。任务结果包含 stdout 和 stderr，客户端还可选择在执行中[增量读取输出](#增量读取输出)。

一条连接的首帧为 `hello`。客户端用 `hello_ok` 的 `proto`、`version` 和 `features` 验证兼容性。`probe` 提供本机后端探测证据。实际准备由选中的后端验证。

```json
{"id":1,"type":"hello","proto":3}
```

帧边界 EOF 关闭服务，截断头部或正文、错误 JSON、错误协议版本也会终止握手或服务。关闭时服务停止并回收自有任务。客户端遇到中断时关闭自有服务，避免重发可能已提交的任务。

## 注册策略

```json
{"id":2,"type":"policy.register","profile":"python-code","workspace":"/home/alice/agent-work"}
```

`profile` 选择可信注册表名称，`source` 提供完整的 v1 TOML。一次只能选择一个来源。两者均省略时，Linux 使用 `python-code`，macOS 使用 `macos-tool-execution`，Windows 使用 `windows-tool-execution`。按声明需要提供绝对路径 `workspace` 及 `agent_root`。Runtime 按执行准备需要分配临时目录。

`policy_ok` 返回当前服务的 `instance_id`、递增的 `generation`、声明的 `document_hash` 和空的 `policy_hash`。注册仅校验并保存完整声明。有执行要求的任务随后独立准备。用 `instance_id` 与 `generation` 共同引用注册，服务重启后旧引用失效。

## 管理任务

```json
{"id":3,"type":"job.run","instance_id":"<current instance>","generation":1,"argv":["/usr/bin/echo","ok"],"timeout_ms":1000,"max_output_bytes":65536}
```

`job.run` 在非空 `argv`、Python `code`、绝对脚本 `path` 或函数 `call` 中恰选一项。可选的 `args` 仅用于 `call`。可选 `cwd` 使用已授权的绝对路径或策略保留变量表达式。`env` 提供任务环境变量，`identity.environment` 中固定的值受保护。`stdin` 可通过 Base64 提供最多 1 MiB 的任务输入。`timeout_ms` 是正整数毫秒，在 Linux、Windows 和 macOS 上均不得超过策略的 `wall_time` 上限。当 `wall_time = "unlimited"` 时，省略 `timeout_ms` 即无运行时限，传入正值可限制本次任务。`max_output_bytes` 控制 stdout 与 stderr 的合计预算，协议上限 1 MiB。Linux 同时执行策略的独立 `stdout_max` 与 `stderr_max`。

对含 `argv` 的请求，Runtime 用本次任务引用的已注册声明评估 [命令权限](policy.md#命令权限)。请求拒绝时返回 `command_permission_denied` 和退出码 126。响应携 `document_hash`，`policy_hash` 为空，且无已注册任务 ID。

`restrictions` 可携 `filesystem`、`capability_drop` 与 `additional_deny`。能力和 syscall 字段使用精确注册名称。文件系统路径须为绝对路径。`filesystem.read_only` 和 `filesystem.read_write` 提供现有授权的子集，`filesystem.deny` 追加拒绝规则，`windows.mxc` 还支持在任务准备时展开的 [glob 拒绝规则](policy.md#windows-glob-拒绝规则)。`filesystem.add_read_only` 和 `filesystem.add_read_write` 在收窄后为本次任务追加授权。追加的授权由调用方 Agent 负责批准，服务按原样应用，规则见 [任务扩展](policy.md#任务扩展)。除追加外，其余字段仅收紧本次任务的策略。

对于 `filesystem.deny`，Schema 检查绝对路径前缀，并要求 Windows 盘符根目录之后的首个路径组件非空。Runtime 根据已注册策略的后端校验路径组件和 glob 语法。

Linux 默认只支持[拒绝目录及其子树](policy.md#目录拒绝规则)。目标缺失时跳过该项，并在任务准备报告中发出警告。若已注册的可信 profile [显式授权可写根目录](policy.md#linux-根目录授权)，`filesystem.deny` 也可追加普通文件，目标缺失时任务准备失败。任务请求不能自行开启根授权。

Linux 允许在 `read_only` 中保留可信 profile 已授权的 `/dev` 普通文件或目录，仍须通过设备视图校验。`read_write`、`deny`、`add_read_only` 和 `add_read_write` 拒绝该树，设备节点由可信 profile 的设备视图决定。

`job.started`、`job.done` 和 `job.info` 的 `expansion` 列出追加实际增加、且后端准备后仍保留的授权（`mode` 为 `read_only` 或 `read_write`，以及 `path`）。例如 `windows.mxc` 的 glob 拒绝规则覆盖的追加授权会被后端移除，不出现在此列表中。没有追加时为 `null`。只有报告 `filesystem.expansion` 控制项的后端才会接收这类任务，否则 `job.run` 返回 `policy_unsupported`。

| 请求 | 响应及效果 |
|---|---|
| `job.run` | 成功时返回 `job.started`，含 `job_id`、注册引用、两个摘要、准备报告及 `expansion`。 |
| `job.output` | 按两路字节偏移量读取开启了 `stream_output` 的任务，返回一帧 `job.output`。 |
| `job.wait` | 按 `job_id` 等待。可选 `timeout_ms` 范围 0 至 1000。等待未完成为 `job.pending`，完成后返回 `job.done` 及结果。 |
| `job.kill` | `job.killed` 确认停止请求。用 `job.wait` 检查结果和清理。 |
| `job.inspect` | 返回当前任务摘要。 |
| `job.list` | 返回已登记任务摘要列表。 |
| `job.forget` | 释放已确认清理的任务。 |
| `policy.forget` | 用 `instance_id`、`generation` 释放声明。先释放所有引用该注册的任务。 |

`job_id` 是不透明标识。`job.started` 表示已提交，安装和载荷执行状态按结果报告。`job.done` 的外层保留相同的注册引用和两个摘要。结果携退出原因、耗时、进程回收证据、准备报告和实际执行信息。`stdout`、`stderr` 采用标准带填充 Base64。结果的 `cleanup.completed` 和 `cleanup.scope` 表明后端确认的清理范围。等待预算耗尽不改变任务本身的执行超时。

Linux Process 在单次受限 Worker 中执行 Python 载荷。`call` 使用 `module:qualified_function` 和 JSON 对象形式的关键字参数。`job.run.pool`、`pool.ensure` 和 `pool.drop` 返回 `policy_unsupported`，策略中的 `execution.*` 仍仅解析。macOS 对 Python Worker 请求继续拒绝执行。

## credential_ref.v1

这是一项供**可信命令**使用的可选能力，字段、授权范围和错误响应可能变化。
受信宿主仅在启动 `serve` 时通过 `--credential-endpoint` 指定本机地址。示例命令如下。

```sh
# Linux
hypershell serve --stdio --credential-endpoint /run/adv/vault.sock
# Windows PowerShell
hypershell serve --stdio --credential-endpoint '\\.\pipe\adv-0123456789abcdef0123456789abcdef'
```

省略参数时不声明 `credential_ref.v1`，受管请求返回 `credential_denied`，普通作业不受影响。
环境变量、策略和作业请求均不能启用或更改端点。缺值、重复或地址格式错误时启动失败。
Linux 绝对路径不能含空路径段、`.` 或 `..`。命令行仅传地址，不得传入凭据或引用。
`hello_ok.features` 中的 `credential_ref.v1` 表示已配置解析器。服务可用性和对端校验在
实际查询时检查。客户端不得把不支持该能力的受管调用改为普通作业。

仅在命令型 `job.run` 中增加以下字段。

```json
{
  "credential_ref": "sk-tool-0123456789abcdef0123456789abcdef",
  "credential_env": "API_TOKEN"
}
```

`credential_ref` 为完整的 `sk-tool-` 加 32 个小写十六进制字符。
后缀由外部服务对独立标识组合求 SHA-256 后截取，运行时不重算。
`credential_env` 可选，用于限定授权变量名。无引用时应同时省略两个字段。
普通环境变量值不触发解析。`credential_ref` 或 `credential_env` 显式传入 null、
空引用、单独传入变量名均失败。受管请求的 `env` 只能省略或传入 `null`、`{}`。
非空 `env` 在查询前返回 `invalid_request`，包括与凭据变量名无关的工具配置。
需要固定配置时，由受信调用方预先配置策略的 `identity.environment`。

### 查询与作业准入

控制器先检查作业参数、命令规则、后端能力及变量冲突，再调用本地凭据服务。
运行时在查询前和实际准备作业时复用同一组准入检查，拒绝超过策略
`resources.wall_time` 上限的 `timeout_ms`。Linux 针对不含斜杠的命令名检查
策略环境的 `PATH`，要求非空且每个目录均为绝对路径。可执行文件仍由作业在
沙箱内选择。Windows MXC
拒绝非空的 `capability_drop`、`additional_deny` 以及 `clear_environment=false`，
也拒绝非 `fresh` 进程模型、显式 `exec_paths` 或 `allow_child_processes`。
MXC 在查询前用未注入的环境检查本地路径、文本和请求编码大小，返回授权后
用最终环境重新构建请求。授权值可能增加报文长度，文件系统状态也可能变化。
本地预检拒绝不消耗查询额度。每个控制器在任意一秒内最多发起 8 次查询，
已发起的查询即使通信失败或被凭据服务拒绝也计入。超限直接拒绝。
服务返回后重新检查策略代次、注册容量及执行条件。后端资源准备、进程启动
仍可能失败，查询成功并不保证命令已经运行。

暂定操作 `resolve` 每次连接收发一个 UTF-8 JSON 请求及响应，操作名不进入报文。
请求包含 `version`（1）、`reference`（完整引用）和 `launch_sha256`（紧凑
UTF-8 JSON 数组 `[生效工作目录, argv]` 的 SHA-256，64 个小写十六进制字符）。

成功响应形如 `{"name":"API_TOKEN","value":"<synthetic>"}`，上限 8192 字节。
仅接受 API_TOKEN、PIP_INDEX_URL、GH_TOKEN、GH_ENTERPRISE_TOKEN 中的一个。
值为 1 到 4096 字节，禁止 NUL 和换行。授权拒绝可返回 `{}`。
策略环境与目标名冲突时拒绝查询，不区分大小写。未指定目标名时，
任何候选名冲突都会被拒绝。失败时不启动命令。

### 本机传输约定

- Linux `linux.process` 使用绝对路径 Unix 套接字。每个 JSON 帧前加 4 字节
  大端长度。路径各级不允许符号链接或 `..`，通过文件描述符固定后再连接。
  套接字不能向组或其他用户开放，所有者和 `SO_PEERCRED` 对端 UID 都必须
  等于控制器有效 UID。连接与所有分段读写共用两秒期限。部署方仍须保护父目录，
  防止同一 UID 下的非受信进程冒用服务。
  这些检查只验证服务端。作业可能与控制器共用宿主 UID，套接字权限 `0600`
  和 UID 无法让服务端区分两者。部署时须把套接字置于所有作业均不可见的
  宿主私有目录，工作区、只读挂载、额外文件授权及别名均不得覆盖该目录。
  若无法保证隔离，凭据服务必须独立鉴别控制器身份并拒绝来自作业的请求。
  两者均无保障时不得指定 `--credential-endpoint`。测试中的模拟服务使用端点隔离。
- Windows 仅允许离线 `windows.mxc`，拒绝 Host、代理和 Legacy 作业。
  使用本机消息型管道 `\\.\pipe\adv-<32 位十六进制随机标识>`，标识独立于引用。
  收发各一条消息，写入前切换到消息读取模式，字节型管道及超长消息均拒绝。
  服务端须限制 ACL、禁止远程客户端并防止管道抢占。控制器同时只允许一次
  管道查询。读写共享两秒期限。超时后控制器取消未完成的 I/O，等待其结束，
  再关闭句柄并释放查询名额。旧服务实例保持打开时，新实例仍可处理下次查询。

### 授权与输出边界

此通道独立于 Policy v1 尚未实现的 `[secrets]`，其中的 `default` 和 `grants`
不参与授权。`launch_sha256` 不绑定策略身份、文件内容、文件系统授权、环境
或网络权限。受信调用方必须先核准命令及实际策略，凭据服务负责调用身份、
授权、有效期与防重放。如需把授权绑定到指定策略，应在契约支持前禁用该能力。

受管作业只使用策略环境和获批变量。拒绝 stdin、Python、
池和流式输出。`job.output` 返回 `credential_denied`。`job.wait` 保留标准结果
结构和终止原因，区分正常退出 124 与超时。运行时在保存最终结果前丢弃两路
输出与后端详情，并替换自由文本错误。执行期间仍会临时捕获输出。
命令和子进程可以读取获批变量并通过文件或获准网络发送数据，输出保护不能
隔离不可信代码。无引用作业沿用原有环境、输出和生命周期。

## 增量读取输出

检查 `hello_ok.features` 中是否有 `job.output`。有此能力时，提交任务可设置 `stream_output=true`，默认关闭。Linux Process、macOS Seatbelt 和 Windows MXC 支持此功能。选用不支持的后端时，开启流式输出会在准备阶段返回 `policy_unsupported`。连接使用原有的 proto=3 请求响应顺序，服务不会主动发送事件帧。

```json
{"id":3,"type":"job.run","instance_id":"<current instance>","generation":1,"argv":["/bin/sh","-c","printf hello; sleep 1; printf done"],"stream_output":true}
```

假设 `job.started` 返回的 `job_id` 为 `"2"`，客户端可发出下列请求。

```json
{"id":4,"type":"job.output","job_id":"2","stdout_offset":0,"stderr_offset":0,"max_bytes":65536,"timeout_ms":200}
```

如果此时只写出了 `hello`，服务将返回以下内容。

```json
{"id":4,"type":"job.output","job_id":"2","stdout":"aGVsbG8=","stderr":"","stdout_offset":5,"stderr_offset":0,"eof":false}
```

| 参数 | 默认值 | 含义 |
|---|---|---|
| `stdout_offset`、`stderr_offset` | 各为 0 | 从该路的第几个原始字节开始读。不得超过已捕获长度。 |
| `max_bytes` | 65536 | 每次响应两路原始字节合计上限，范围 1 至 1048576。 |
| `timeout_ms` | 0 | 两路都没有未读数据时最多等待 0 至 1000 毫秒。0 表示立即返回。 |

下一次请求把两路偏移量分别更新为响应中的值（本例为 5 和 0）。偏移量按 Base64 解码后的字节计算。每路独立保序，分块可跨行、跨字符，两路之间没有全局顺序。输出到达或任务结束即唤醒等待。等待到期可以返回两个空串和 `eof=false`。同一连接上的其他请求会排在本次读取之后，需及时取消任务时宜使用较短的等待时间。

即使 `eof=true`，也应先处理这一帧的数据。该标志表示任务输出已经结束且本页已读到两路末尾。用 `job.wait` 获取完整结果、退出原因和清理状态，再依次调用 `job.forget` 和 `policy.forget`。任务结束后到释放前仍可按原偏移量重读。未开启流式输出、偏移量越界或参数超出范围会返回 `invalid_request`，任务已释放则返回 `unknown_job`。

读取不会重置任务的累计输出预算。`max_output_bytes` 及各路策略上限仍然生效，超限时保留限额内的字节。子进程必须将数据写入管道，仍在应用缓冲区中的内容无法提前读取。

## 错误

错误响应包含 `id`、`type="error"`、`code`、`message` 和 `exit_code`。常见的策略错误如下。

| code | 含义 |
|---|---|
| `policy_invalid` | TOML 或 Schema 声明无效。响应的 `issues` 携字段路径、原因和可用建议。 |
| `policy_unsupported` | 声明有效，但选择的后端或任务分支无法落实要求。 |
| `command_permission_denied` | 本次提交的命令被 profile 的命令权限规则或默认动作拒绝。 |
| `policy_rejected` | 策略载入、绑定或任务收紧不满足约束。 |
| `unknown_policy` | 注册不存在、已释放或不属于当前服务实例。 |
| `registry_full`、`policy_in_use`、`job_not_reaped` | 达到注册上限或释放条件未满足。 |
| `execution_failed` | 执行准备或运行设施错误。 |

声明已通过校验时错误响应可携 `document_hash`。准备失败时 `policy_hash` 为空。普通非零载荷退出由 `job.done.result` 表达。

## 受管代理结果

准备报告中的 `enforcement.details.network_proxy` 描述代理配置。Windows MXC 还在 `execution.network_proxy` 返回运行信息，`attribution` 为 `dedicated_listener`。Rust 代理的 `tls` 为 `passthrough` 时，`ca_bundle` 为 JSON null；为 `authorized_termination` 时，该字段为任务临时目录中的证书路径模板。客户端应允许空值，任务清理后路径不再有效。

Linux 和 Windows MXC 的 `execution.network_proxy_audit` 返回事件数组。Windows MXC 在网关结束请求失败时返回 `execution.network_proxy_error`，正常退出的任务此时报告运行时错误。透传按 CONNECT 隧道记录，详见[代理审计](audit.md#受管代理结果)。


## 每次调用的资源限额

job.run 可选字段示例为 `"max_memory_bytes":536870912,"max_cpu_percent":1,"max_processes":32`。未设置的字段不发送。内存为正整数字节，CPU 为整机的 1–100%，进程数为 1–4294967294，默认分别为 2 GiB、50%、128。平台差异和配置上限见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
