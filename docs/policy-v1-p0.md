# Policy v1 P0 实施与验收

本页记录 P0 当时的字段和集成验收结果。当前 v1 配置见 [Policy v1](policy.md)。

## 实施范围

T00a 已将 Schema、Core 和原生机制拆为独立 crate。Linux 与 macOS 目标各自选择本机后端依赖。CLI、serve 和 SDK 共用 v1 声明与同一份后端接口。机制归属见 [当前架构](architecture-current.md)。

| 字段或字段组 | Schema 与准备阶段 | 本期执行 |
|---|---|---|
| `version`、`metadata.name/description/labels/owner` | 显式填写，完整声明进入 `document_hash` | 元数据用于标识和报告 |
| `runtime.backend/minimum_boundary/on_unsupported/required_controls/preferred_backends` | 校验名称、枚举、集合和候选顺序 | Core 按已装配后端与能力报告选择，边界不足或必需域延期时拒绝 |
| `identity.mode/uid/gid` | 模式和适用 UID/GID 组合校验 | Linux 普通用户、保留身份、同身份 dedicated 匹配。真实跨身份切换延期 |
| `identity.clear_environment/inherit_environment/environment` | 校验初始环境组合、固定键和 Job 输入 | 启动环境快照、显式策略值与普通 Job 值合成。策略变量一次性展开 |
| `identity.umask/working_directory` | umask 为整数 0 至 511。工作目录为绝对路径或认可变量 | 设置任务初始 umask，在最终视图验证 cwd 和命令。默认 cwd 与 Job 覆盖分开处理。直接 shebang 入口要求精确文件授权固定在私有路径骨架上 |
| `filesystem.read_only/read_only_if_exists/read_write/deny/devices_default/devices_allow` | 严格校验普通路径及设备配置。普通授权列表可被 Job 收窄 | Linux 私有文件视图、同路径挂载、只读属性、安全链接和设备边界。无法安全表达的嵌套 deny 拒绝 |
| `isolation.process_view/filesystem_view/network_view/ipc_scope/hostname_scope/user_scope` | 校验当前登记的各视图 | Linux 独立 PID、mount、network、IPC、UTS 和 user namespace，验证 PID 1 回收。macOS 按能力差异拒绝无法落实的视图 |
| `capabilities.linux.drop/add` | 精确名称、重复和 `ALL` 组合校验，支持 Job drop | 计算最终集合。空集合安装并核验，非空集合延期 |
| `syscalls.preset/additional_deny/action/notify` | 规范名称、预设、动作和组合校验。Job 仅可增加拒绝 | `agent-default` 和 `code-execution` 生效。按目标 ABI 处理范围、异常编号、兼容和动作。非空 notify 及 strict/custom 拒绝执行 |
| `network.*`、`resources.*`、`execution.*`、`workspace.*`、`secrets.*`、`audit.*`、`updates.*`、`backend.*` | 全部按登记字段和适用条件严格校验 | 声明保留为延期。独立的运行时回收和任务参数继续通过本机后端落实 |

## 已核实的结果

| 环境 | 结果 |
|---|---|
| Linux x86_64 工作区 | Rust workspace 测试通过，覆盖纯 Schema、模拟后端选择、控制面和各平台在此构建目标可运行的测试 |
| openEuler 24.03 x86_64 WSL，普通用户 UID 1000，开通 systemd 用户委托 | 54 个 Rust 集成用例和 12 个 SDK 集成用例通过。覆盖 CLI、serve、审计、捕获型信号转发、同路径产物、环境、超时、输出和多线程及后代回收。委托外拒绝路径单独验证 |
| openEuler 24.03 x86_64 WSL，普通用户 UID 65534，开通 systemd 用户委托 | namespace、实际挂载、PID 1、Umask、cgroup 生命周期、安装失败和 Linux 生命周期测试通过。详见 [namespace 验证记录](namespace-testing.md) |
| ABI 和打包 | Linux AArch64 musl 的静态 Runtime 和后端测试二进制交叉构建通过。macOS arm64 的应用与测试交叉编译检查通过。Linux x86_64 静态 wheel 构建、结构验证和已安装 SDK 普通用户执行通过 |
| CLI 与 SDK 摘要 | UID 1000 使用同一个静态二进制，对相同显式策略和相同有效上下文分别通过 CLI 与 SDK 执行，两个摘要一致 |
| 四份设计 Profile | 均通过纯 Schema 校验。执行准备因延期必需域或最低隔离要求拒绝，均未生成 `policy_hash` |
| Linux 直接脚本启动 | UID 1000 委托会话中，解释器等待期间替换宿主脚本目录项，沙箱仍按原路径读取已固定对象。共享父目录下的脚本在解释器启动前拒绝，见 `process_v1` 集成测试 |
| 独立验收入口 | v1/proto=3 执行契约和工具测试在 UID 1000 委托会话通过 29 项，1 项原生 macOS 用例跳过。Linux 独立隔离验收通过 11 项。WSL 报告保留 `release_ready=false`。原生 macOS 独立验收采用 9 项 v1 用例 |

可重复执行的来源包括 `cargo test --workspace --offline --locked`、`cargo tree -p hypershell --target <target> --depth 1`、`cargo check -p hypershell --all-targets --target <target>` 和 Python 的 `verify_wheel.py`。普通用户用例应放在实际的 `systemd-run --user` 委托环境内执行。退出 0 的工作区测试包含根据环境跳过的普通用户用例，委托环境的结果单独列出。

## M1 待验收

- 原生非 WSL Linux x86_64、原生 Linux AArch64、原生 macOS 的运行与失败关闭回归尚未运行。
- `strict`、`custom` 和 Executor 的实际执行按既定计划延期。真实跨身份切换、非空 capability 与常用嵌套 deny 跟踪于 P1。

后续完成的 Linux 进阶项见 [P1 验收记录](policy-v1-p1.md)。macOS 待开发和待验证项见 [macOS 支持缺项](macos-support-gaps.md)。

syscall 规则和 ABI 范围见 [规则表](policy-v1-syscalls.md)。
