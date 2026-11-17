# Policy 编译与快照

策略输入采用 `schema = 1` TOML。机制库只编译调用方注册的 profile；内置 profile 的内容在 CLI 注册，不把 Agent 权限写进 core。

## 输入来源与信任

- 内置名字优先，不能被当前项目或同名文件覆盖。
- 用户 profile 位于 `$XDG_CONFIG_HOME/hypershell/profiles/`，或 `~/.config/hypershell/profiles/`。
- 调用者可明确选择 TOML 文件作为可信基线。
- 项目 `hypershell.toml` 是不可信 overlay，只能收紧已经选择的基线。
- `extends` 只能引用内置/用户 registry 名字，不能引用文件路径或项目文件；循环继承拒绝。

CLI 提供 `profile list`、`profile show NAME_OR_PATH`、`profile validate NAME_OR_PATH [--json]`、`profile init NAME [--from NAME_OR_PATH] [--json]`（从现有 profile scaffolding 一份可编辑的用户 registry 文件，拒绝覆盖同名文件与内置名）。`check` 编译完整逻辑策略并探测能力，通过 Runtime 准备真实执行资源后显式释放，不启动载荷。`profile validate` 不依赖机器的 namespace/Landlock/cgroup 是否可用。

## 严格字段

```toml
schema = 1
name = "example"
extends = "python-code"
landlock = "auto"
abi_required = 3
supervisor_required = false

[fs]
readonly = ["/usr", "/etc/ld.so.cache"]
writable = ["{job_scratch}"]
deny = []
tmp = "private"
backend = "scratch"

[net]
mode = "none"

[unix]
mode = "deny"

[limits]
max_memory = "512M"
max_processes = 32
max_output_bytes = 1048576
timeout = "30s"

[process]
clean_env = true
no_new_privs = true
interactive = false

[degrade]
allow = []
```

未知字段/schema/枚举拒绝。内存整数按字节，`K/M/G/T` 或 `KiB/MiB/GiB/TiB` 按 1024 倍计算；timeout 整数按毫秒，字符串支持 `ms/s/m`。零、负数或溢出限额拒绝。NNP 是硬要求，不能通过 profile 关闭。

`fs.backend` 支持 `plain` / `scratch` / `workspace` 的工作目录生命周期描述；它不选择隔离机制。workspace 运行后端留待，当前执行返回 `Unsupported`。`net.mode` 支持 `none/host/restricted`，restricted 的 TCP 端口用 `connect_tcp` 表达；restricted 执行尚未实现，能力层始终拒绝，不根据宿主的较新 Landlock ABI 假称支持。`unix.mode` 为 `deny/host`，host 当前执行返回 `Unsupported`，不以文件路径 deny 假称连接隔离；allowlist/on-behalf 尚未实现。

## Linux 基础隔离与 Landlock 增强

Linux 执行始终要求 user/mount namespace 文件系统隔离、`no_new_privs` 和 seccomp。只读挂载、授权路径之外不可达、降权及执行期系统调用过滤共同形成基础边界；即使 Landlock 完全关闭，也必须满足这些要求。namespace 初始化失败一律拒绝启动，不自动切换成仅有 Landlock 的沙箱。

顶层 `landlock` 字段控制附加的 Landlock 层，省略时为 `auto`：

| 模式 | 行为 |
|---|---|
| `auto` | 实测可用且满足 `abi_required` 时叠加；确认不可用或 ABI 不足时继续 namespace 基础隔离，并报告 `LandlockUnavailable`。选中后的规则构建或安装错误仍拒绝启动。 |
| `required` | Landlock 必须可用且满足 `abi_required`，否则拒绝启动；namespace 仍是必需基础层。 |
| `off` | 执行计划不构建或安装 Landlock；报告 `LandlockDisabled`，namespace 和 seccomp 仍完整生效。 |

`abi_required` 仍是正整数，但现在表示启用 Landlock 增强时所需的最低 ABI。当前只实现至 ABI 3 的文件系统规则；例如 `abi_required=4` 即使运行在更新内核上，也会在 `required` 模式拒绝，在 `auto` 模式跳过增强。`off` 不以 Landlock ABI 判断执行就绪。只读挂载独立提供截断保护，因此无 Landlock 不会触发旧 ABI 的全局 truncate/ftruncate 禁令。

已有策略若需要保留“没有 Landlock 就拒绝执行”的要求，应显式增加 `landlock="required"`；仅有 `abi_required=3` 的旧策略现在采用默认 `auto`。内置 Linux `python-code`、`default` 和 `agent-base` 默认使用 `auto`。macOS 使用 Seatbelt，不接受显式的 Linux Landlock 配置。

策略继承、项目 overlay 和 CLI overlay 的 Landlock 模式只能沿 `off → auto → required` 收紧，或保持不变。需要关闭增强时，应选择明确声明 `landlock="off"` 的独立可信根 profile，不能在继承 `python-code` 的子 profile 或项目文件中把 `auto` 降为 `off`。

## 单调收紧

权限按路径树语义求交集，允许把授权根收窄到其子目录；writable 同时含读取权限，但 readonly 不赋予写权限。显式请求超出父策略的权限会报告错误（overlay 与 `extends` 继承一律拒绝放宽，不再静默夹紧）。限额只能取较小值（请求增大报错），deny 集合取并集，允许降级项取交集。网络 `host` 可收窄到 restricted 或 none；restricted 只可缩小端口集合，none 不能放宽。进程约束也不能撤回 NNP 或 clean_env。

路径占位符 `{workspace}`、`{job_scratch}`、`{home}`、`{uid}` 与 `~` 在控制面展开。快照只保存规范化的绝对路径；拒绝 `..`、未知占位符和不支持的 `~user`。已存在路径及祖先的 symlink 会解析，避免通过 symlink 把项目请求伪装成基线内的子目录。精确的 `/dev/null` 保留该字面路径，不在编译时跟随其 symlink 改为授权其他目标；执行规则会对实际固定 FD 校验设备身份并拒绝 symlink。缺失尾部路径可作为未来 scratch/state 路径描述。

统一策略暂不支持在 allow 根内表达 deny 洞，以便挂载计划和可选 Landlock 层保持相同的授权集合。deny 覆盖整个授权根时可删除该根；deny 落在授权根内部时拒绝编译，不能把未兑现的 deny 当成隔离成功。

编译器为所有策略加入 Docker socket 与用户 bus 默认拒绝集（包含 `/var/run` canonical 别名），在 overlay 合并后强制加入并纳入 hash。`deny=[]` 不会撤销它们；`/`、`/run` 等覆盖默认拒绝路径的宽授权会失败关闭。UnixDeny 同时阻止实际客户端和可改投外部的 datagram socketpair，路径拒绝列表不等同于 Unix connect 过滤。

## 快照与世代

一个 Runtime 持有一个 `PolicyCompiler`。成功编译才分配 generation，从 1 起单调递增；失败不消耗 generation。`PolicySnapshot` 字段私有，仅提供只读 getter 和 JSON 序列化；没有反序列化构造入口，不能用不可信 JSON 绕过编译。

`profile_hash` 是规范化有效策略 TOML 的 BLAKE3。键顺序、数组顺序和 generation 不影响等价策略的哈希；展开后的路径改变会改变哈希。BLAKE3 使用 pure Rust 路径并验证 musl 构建。

编译逻辑权限由 `LaunchPlan::compile_enforcement` 独立构造 namespace 计划、可选 Landlock ruleset 与 seccomp BPF，见 [内核执行规则](enforcement.md)。`check` 经 Runtime 实际准备成功时标明 `execution_policy_compiled=true`，并单独给出 `execution_enforcement`；`enforcement_installed=false`、`workload_executed=false`。准备/清理失败单列 `preparation_error` 并返回失败。`profile validate` 仍为 `execution_policy_compiled=false`。二者均保留 `policy_compiled=true` 和快照 `enforcement="pending"`：不可变逻辑快照不混入每次计划的内核状态。详见 [CLI](cli.md)。

未使用的 `SnapshotDocument` 包装类型已移除。当前控制协议是私有 stdio 上的有界长度前缀 IPC，见 [proto=2](protocol.md)。`policy.register` 接收基线 TOML/可信 profile 选择与收紧 overlay，由服务持有的 PolicyCompiler 分配 generation；不将外部 snapshot 反序列化为执行授权。

| snapshot 字段 | JSON 类型/约定 |
|---|---|
| `schema` | 整数 1 |
| `generation` | 从 1 起的整数，Runtime 内单调递增 |
| `profile_name` / `profile_hash` | 名字字符串 / 64 字符 BLAKE3 十六进制 |
| `requirements` | landlock、abi_required、net_mode、supervisor_required、degrade_allow |
| `fs` | 绝对路径数组 readonly/writable/deny；tmp 与 backend 枚举 |
| `net` / `unix` | 网络模式与 TCP 端口数组 / Unix socket 模式 |
| `limits` | max_memory 字节、max_processes、max_output_bytes、timeout_ms；未指定为 null |
| `process` | clean_env、no_new_privs、interactive 布尔值 |
| `workspace_root` | 规范化绝对路径字符串 |
| `job_scratch_root` | 规范化任务根，纳入 hash；scratch 执行时必须尚不存在 |
| `enforcement` | `pending`，逻辑快照不含每个 LaunchPlan 的内核编译状态 |

## 内置 profile

`python-code` 和 `default` 为 Exec 基线，网络默认 none。`python-code` 和 `agent-base` 显式将 `/dev/null` 列入 writable（同时授予读取），支持 Shell 后台任务、输入/输出重定向和 Python `subprocess.DEVNULL`；`default` 与 `jiuwen-swarm` 按继承取得该授权。该权限不是 core 的隐式默认项，项目 overlay 可通过 deny 删除，但不能把它扩为 `/dev` 或其他设备。scratch 后端仅为有效策略中的精确 `/dev/null` 放开任务根外 writable 限制，执行前验证设备身份，见 [文件系统后端](filesystem.md)和[内核执行规则](enforcement.md)。

`agent-base` 的 Guard 过渡网络为 host，明确保留 IMDS、localhost 和内网风险。`hermes`、`openclaw` 仅继承 agent-base，保持未认证占位；`jiuwen-swarm` 以真实 `workswarm==0.2.7 --help` 完成启动实测，沿用基线权限并增加 `{home}/.ssh` 拒绝，不增加宿主私有目录授权。workspace 覆盖被拒绝 SSH 路径会编译失败。该 profile 仍非生产，完整会话/API/工具未认证。
