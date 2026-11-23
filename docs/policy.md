# Policy v1

每次运行选择一份可信 TOML 或完整内置 Profile。配置使用 `version = 1`。通用章节及适用字段均显式填写，包含延期执行的章节。可从 [完整 Linux 示例](../profiles/python-code.toml) 开始，或用 `hypershell profile init my-agent` 生成用户 Profile。

| 章节 | 当前 Linux 行为 |
|---|---|
| `version`、`metadata` | 严格校验、展示及声明摘要。显式填写名称、描述、标签、所有者 |
| `runtime` | 校验后端名称、候选顺序、最低隔离边界和必需控制。后端不足时拒绝执行 |
| `identity` | 校验身份模式与条件 UID/GID。支持同身份 `dedicated_user`，控制进程具备实际凭证和映射权限时可切换至指定非 root 身份。初始环境、工作目录和 `umask` 逐任务应用 |
| `filesystem` | 按 `read_only` 和 `read_write` 授权同路径视图。显式 `deny` 优先，覆盖目标目录及其子树，适用于可写父目录下的嵌套路径 |
| `isolation` | Linux 私有进程、文件系统、网络、IPC、UTS 和用户视图。独立网络视图不会建立 FQDN 或 HTTP 规则 |
| `capabilities.linux` | 声明 `drop`、`add`，应用 Job 额外 drop。实际任务 user namespace 能落实最终集合时，P/E/I/A/B 五组收敛至本次目标 |
| `syscalls` | Linux 执行 `agent-default`、`code-execution`，支持附加拒绝与 `errno`、`kill_process` 动作 |
| `resources` | Linux 执行 CPU、内存、swap、PID、FD、墙钟与输出限额。磁盘配额延期，整组列为必需控制时拒绝执行 |
| `network`、`execution`、`workspace`、`secrets`、`audit`、`updates`、`backend.*` | 严格解析与静态校验。列入必需控制的延期域导致执行拒绝 |

Linux 固定核验 NNP。cgroup 委托用于硬限额和任务回收。Job 可缩短策略墙钟上限，并设置两路输出的合计预算。各字段约束见 [Linux 资源限额](resources.md)。syscall 预设 `strict`、`custom` 和非空 `notify` 通过相应的声明校验后仍会拒绝执行。

`dedicated_user` 的目标 UID/GID 发生变化时，可信子进程清空补充组，然后设置目标主 GID 和 UID。调用者需自行提供实际权限。任务启动后，固定 Linux syscall 规则拒绝再次修改身份和补充组。能力报告列出起始集合、基线、Job 移除和最终目标，执行结果记录启动前核验通过的能力集合。

## 任务绑定与收紧

- `${WORKSPACE}` 和 `${AGENT_STATE}` 来自可信调用方显式传入的绝对目录。
- `${SANDBOX_TMP}` 是每个引用它的任务独占目录。授权列表决定该目录在沙箱中可见。策略可显式使用 `TMPDIR` 等环境键。
- Job 通过文件系统授权替换或 deny、capability drop、syscall additional deny 收紧策略。Job env 可以设置普通键，策略显式的固定值受到保护。Job cwd 在最终授权视图中校验。
- `identity.working_directory` 和 Job cwd 支持可信路径变量。应用以用户实际身份验证可达目录和可执行对象。裸命令只从最终 `PATH` 查找。

Linux 对原生可执行文件使用已核验的文件描述符。带 shebang 的脚本由内核将脚本路径交给解释器。直接启动脚本要求其路径由精确文件授权固定，且所在父目录均由沙箱私有路径骨架提供。授权的共享目录不能保证这个条件，运行会在 `ScriptPath` 阶段拒绝。

### 目录拒绝规则

在策略中使用绝对路径或受信任的路径变量，Job 追加规则使用绝对路径。Linux 在准备任务时规范化展开后的绝对路径，并解析符号链接至最终目标。若任务视图通过 grant 直接暴露了同一条显式声明的原路径，该路径也被遮蔽。匹配以路径组件为单位。拒绝 `/workspace/.ssh` 会拒绝该目录及 `/workspace/.ssh/config`，同时保留其他获准路径，例如 `/workspace/.ssh-backup`。

任务私有 mount namespace 遮住授权视图中命中的目录。挂载点自身可能仍可见，但只呈现空挂载的元数据。符号链接由内核解析，指向被遮蔽目录的链接会受该遮蔽约束，指向获准副本的链接仍可使用。副本、硬链接、bind 别名与其他 grant 视图各自按路径判断。策略作者需逐一声明需要遮蔽的目录，或将它们排除在授权范围之外。Linux 无需不可变文件系统，也不会扫描目录查找别名。

目前仅支持目录级拒绝，准备时发现已存在的目标为非目录会返回不支持。若路径不存在，包括符号链接悬空或某个中间组件为非目录，准备报告会发出警告，CLI `run` 也将警告输出到 stderr。本次任务跳过该项，其声明仍参与 `document_hash`，实际未安装的遮蔽不进入 `policy_hash`。准备时有目录但启动安装无法核验时，任务在载荷执行前失败。

遮蔽固定到启动时核验的目录项。同路径的私有祖先挂载可限制任务内的目录重命名。宿主在另一个命名空间对共享目录树进行重命名、删除或替换可能改变任务视图，Runtime 不追踪这种变化或重新安装遮蔽。

## 检查与标识

`policy check` 只校验声明，报告合法声明的 `document_hash`、活跃绑定和延期域。适用的字段建议随诊断返回。 `policy explain` 在本机上下文准备计划并释放资源。准备成功时提供 `policy_hash` 和机制报告。

`document_hash` 标识归一化的完整声明。 `policy_hash` 标识选定后端、实际规则和任务收紧后的有效约束。 `generation` 是控制实例内的成功注册编号。同一注册可提交多个独立任务，分别报告准备、安装及回收状态。

具体命令见 [CLI](cli.md)。执行支持边界和验证结果见 [P0 验收记录](policy-v1-p0.md)和 [P1 验收记录](policy-v1-p1.md)。
