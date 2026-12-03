# Policy v1

每次运行选择一份可信 TOML 或完整内置 Profile。配置使用 `version = 1`。必需章节及适用字段均显式填写，包含延期执行的章节。`[network]` 可以省略。将 `network` 列为 `runtime.required_controls` 时，必须显式声明该表。可从 [完整 Linux 示例](../profiles/python-code.toml) 开始，或用 `hypershell profile init my-agent` 生成用户 Profile。

| 章节 | 当前 Linux 行为 |
|---|---|
| `version`、`metadata` | 严格校验、展示及声明摘要。显式填写名称、描述、标签、所有者 |
| `runtime` | 校验后端名称、候选顺序、最低隔离边界和必需控制。后端不足时拒绝执行 |
| `identity` | `unprivileged` 要求非 root 身份。`dedicated_user` 指定身份，跨 UID/GID 需要实际凭证和映射权限。`inherit` 使用调用方身份。初始环境、工作目录和 `umask` 逐任务应用 |
| `filesystem` | 默认拒绝访问未被授权覆盖的宿主路径。通过任务私有 mount namespace 安装 `read_only`、`read_write` 和存在的 `read_only_if_exists` 授权。显式 `deny` 优先，覆盖目标目录及其子树，适用于可写父目录下的嵌套路径。设备通过独立的设备视图授权 |
| `isolation` | 分别选择进程、IPC 和主机名视图的 `private` 或 `inherit`。私有主机名视图可以设置 `hostname` |
| `network` | 可省略。省略时继承启动器的网络，不安装网络过滤规则。显式离线策略通过私有 network namespace 和 seccomp 执行。受控 DNS、出站白名单或 TLS/HTTP 检查在准备阶段拒绝 |
| `capabilities.linux` | 声明 `drop`、`add`，应用 Job 额外 drop。实际任务 user namespace 能落实最终集合时，P/E/I/A/B 五组收敛至本次目标 |
| `syscalls` | Linux 执行 `agent-default`、`code-execution`，支持附加拒绝与 `errno`、`kill_process` 动作。`session_control = true` 是服务监督载荷的显式信任声明：仅解除 `setsid` 的无条件拒绝（监督进程为每个服务建独立会话以便按进程组收割）；pid namespace、cgroup 与其余固定拒绝集（含 `setns`）不受影响，默认仍拒绝 |
| `resources` | Linux 执行 CPU、内存、swap、PID、FD、墙钟与输出限额。磁盘配额延期，整组列为必需控制时拒绝执行 |
| `execution`、`workspace`、`secrets`、`audit`、`updates` | 严格解析与静态校验。列入必需控制的延期域导致执行拒绝 |
| `backend.microvm` | 唯一登记的后端专用表，可省略。目前仅做声明校验 |

Linux 固定核验 NNP。cgroup 委托用于硬限额和任务回收。Job 可缩短策略墙钟上限，并设置两路输出的合计预算。各字段约束见 [Linux 资源限额](resources.md)。syscall 预设 `strict`、`custom` 和非空 `notify` 通过相应的声明校验后仍会拒绝执行。

`dedicated_user` 的目标 UID/GID 发生变化时，可信子进程清空补充组，然后设置目标主 GID 和 UID。调用者需自行提供实际权限。任务启动后，固定 Linux syscall 规则拒绝再次修改身份和补充组。能力报告列出起始集合、基线、Job 移除和最终目标，执行结果记录启动前核验通过的能力集合。

## 隔离视图

`[isolation]` 的三个视图都需显式填写。`private` 要求任务拥有相应的私有视图，`inherit` 沿用启动器所在的对应 namespace。Linux 后端从 `[identity]`、`[filesystem]`、`[network]` 和 `[isolation]` 推导所需 namespace，并按内核支持情况自动附加 Landlock 文件规则。

| 字段 | `private` | `inherit` |
|---|---|---|
| `process_view` | 独立 PID namespace，由任务内的 PID 1 回收子进程 | 沿用启动器的 PID 视图，任务树由 cgroup 管理和回收 |
| `ipc_scope` | 独立 IPC namespace，隔离 System V IPC 对象和 POSIX 消息队列 | 沿用启动器的 IPC namespace |
| `hostname_scope` | 独立 UTS namespace，可以设置 `hostname` | 沿用启动器的 UTS namespace |

下例为完整 v1 profile 中的 `[isolation]` 片段。`hostname` 是可选的字面值，只适用于 `hostname_scope = "private"`。主机名最长 64 个 ASCII 字节，点分标签各为 1–63 个字节，允许字母、数字和标签内部的连字符。省略时，新 UTS namespace 继承启动器的初始主机名。指定时，可信子进程在运行载荷前设置主机名，设置失败则拒绝启动。

```toml
[isolation]
process_view = "private"
ipc_scope = "private"
hostname_scope = "private"
hostname = "agent-runner"
```

在完整的可信 profile 中选择 `hostname_scope = "inherit"` 并省略 `hostname`，即可沿用启动器的主机名视图。文件及身份规则继续按所选 profile 应用。网络继承与显式离线配置见 [网络与 Unix socket](network.md)。

## 任务绑定与收紧

- `${WORKSPACE}`（任务目录）和 `${AGENT_ROOT}`（agent 服务与配置树）来自可信调用方显式传入的绝对目录；CLI 的 `profile init` 会把模板 `${AGENT_ROOT}` 占位符按惯例根目录展开成字面量，`${WORKSPACE}` 也可在 init 时钉死，否则运行时绑定（默认为启动目录）。
- `${SANDBOX_TMP}` 是每个引用它的任务独占目录。授权列表决定该目录在沙箱中可见。策略可显式使用 `TMPDIR` 等环境键。
- Job 通过文件系统授权替换或 deny、capability drop、syscall additional deny 收紧策略。Job env 可以设置普通键，策略显式的固定值受到保护。Job cwd 在最终授权视图中校验。
- `identity.working_directory` 和 Job cwd 支持可信路径变量。应用以用户实际身份验证可达目录和可执行对象。
- Linux 和 macOS 从最终任务环境的 `PATH` 查找裸命令。Windows MXC 使用启动器的原生搜索环境。需要固定 Windows 的入口程序时，传入可执行文件的绝对路径。 [Windows 可执行文件查找](cli.md#windows-可执行文件查找)

Linux 对原生可执行文件使用已核验的文件描述符。带 shebang 的脚本由内核将脚本路径交给解释器。直接启动脚本要求其路径由精确文件授权固定，且所在父目录均由沙箱私有路径骨架提供。授权的共享目录不能保证这个条件，运行会在 `ScriptPath` 阶段拒绝。策略可用 `execution.script_launch = "interpret"` 显式选择信任脚本解释：沙箱读取 shebang，以 fd 核验过的解释器为 argv[0]、脚本作为参数启动——与调用方手写 `/bin/sh SCRIPT` 同构；默认 `refuse` 保持拒绝。

### 路径授权与符号链接

`read_only` 和 `read_write` 中的路径必须存在。`read_only_if_exists` 是可省略的只读路径列表，语法与 `read_only` 相同。准备时仅在声明路径不存在时跳过可选项。已存在的悬空链接、循环、权限错误或不受支持的对象仍会拒绝准备。Job 可收窄普通路径授权，协议字段为 `read_only`、`read_write` 和 `deny`。Linux 的四个普通策略路径列表与 Job 的三个列表均拒绝 `/dev` 及其子路径。展开变量和解析链接时继续核验路径边界。

Linux 文件系统后端按固定规则处理符号链接，允许在授权列表中声明末组件为符号链接的路径。链接的最终目标必须已被 Job 收紧及 `deny` 处理后的独立授权覆盖，匹配以路径组件为单位。`read_write` 链接要求目标具有有效可写授权。`read_only` 链接的目标有可写授权覆盖，或目标目录下存在可写挂载时，Linux 在链接路径提供递归只读的挂载视图。目标侧各路径按原有授权访问。已授权目录中的普通链接由内核按任务视图解析。

内置 Linux profile 将 `/lib64` 声明为可选只读路径。它存在时与其他授权路径使用同样的校验规则，缺失时仍可准备任务。程序自身需要的解释器路径须在任务视图中可达。详见 [文件系统后端](filesystem.md#namespace-文件系统视图)。

### 设备视图

Linux 配置文件必须显式填写 `devices_default` 和 `devices_allow`。没有额外设备时填写 `devices_allow = []`。六份内置 Linux profile 使用 `allow`，这六份 profile 的附加设备列表均为空。

| 模式 | Linux 行为 |
|---|---|
| `deny` | 空列表时不创建 `/dev`。列表非空时，在私有路径骨架中只提供列出的设备 |
| `allow` | 在私有 `/dev` 中提供标准设备，并加入列出的设备 |
| `all` | 提供启动器的设备视图，按 IPC 设置和固定规则安装私有挂载及遮盖。`devices_allow` 必须为空 |

在 Linux 上，`devices_allow` 只接受 `/dev` 下真实字符或块设备的规范绝对路径。准备时检查节点存在性和类型，拒绝符号链接、`/dev/ptmx`、`/dev/pts` 及其子路径。 `allow` 中额外设备不得覆盖 Runtime 生成的路径。与标准设备重复的条目合并为同一设备。已经把 `/dev/null` 等设备放入普通读写列表的配置应将该路径移入 `devices_allow`，或选用提供该设备的模式。

设备视图由可信 profile 决定。Job 的普通路径收紧规则不改变设备视图。macOS Seatbelt profile 可省略这两个字段。旧配置中的 `devices_default = "deny"` 和 `devices_allow = []` 仍可解析，其他设备配置会被拒绝。Seatbelt 设备访问由其文件访问规则控制。Linux 的挂载、共享内存和终端细节见 [Linux 设备视图](filesystem.md#linux-设备视图)。

### 目录拒绝规则

在策略中使用绝对路径或受信任的路径变量，Job 追加规则使用绝对路径。Linux 在准备任务时规范化展开后的绝对路径，并解析符号链接至最终目标。若任务视图通过 grant 直接暴露了同一条显式声明的原路径，该路径也被遮蔽。匹配以路径组件为单位。拒绝 `/workspace/.ssh` 会拒绝该目录及 `/workspace/.ssh/config`，同时保留其他获准路径，例如 `/workspace/.ssh-backup`。

任务私有 mount namespace 遮住授权视图中命中的目录。挂载点自身可能仍可见，但只呈现空挂载的元数据。符号链接由内核解析，指向被遮蔽目录的链接会受该遮蔽约束，指向获准副本的链接仍可使用。副本、硬链接、bind 别名与其他 grant 视图各自按路径判断。策略作者需逐一声明需要遮蔽的目录，或将它们排除在授权范围之外。Linux 无需不可变文件系统，也不会扫描目录查找别名。

目前仅支持目录级拒绝，准备时发现已存在的目标为非目录会返回不支持。若路径不存在，包括符号链接悬空或某个中间组件为非目录，准备报告会发出警告，CLI `run` 也将警告输出到 stderr。本次任务跳过该项，其声明仍参与 `document_hash`，实际未安装的遮蔽不进入 `policy_hash`。准备时有目录但启动安装无法核验时，任务在载荷执行前失败。

遮蔽固定到启动时核验的目录项。同路径的私有祖先挂载可限制任务内的目录重命名。宿主在另一个命名空间对共享目录树进行重命名、删除或替换可能改变任务视图，Runtime 不追踪这种变化或重新安装遮蔽。

## 检查与标识

`policy check` 只校验声明，报告合法声明的 `document_hash`、活跃绑定和延期域。适用的字段建议随诊断返回。声明使用 `devices_default = "all"` 时，检查提示 Linux 宿主设备透传。`policy explain` 在本机上下文准备计划并释放资源。准备成功时提供 `policy_hash` 和机制报告。Linux 报告的 `filesystem_read_only_if_exists` 列出参与授权和因缺失而跳过的可选路径，`filesystem_aliases` 列出已准备的别名、目标、权限和安装方式。设备视图报告列出准备情况及设备警告。

`document_hash` 标识归一化的完整声明。 `policy_hash` 标识选定后端、实际规则和任务收紧后的有效约束。 `generation` 是控制实例内的成功注册编号。同一注册可提交多个独立任务，分别报告准备、安装及回收状态。

具体命令见 [CLI](cli.md)。执行支持边界见本页各节。
