# macOS 后端支持缺项

本轮 P1 以 openEuler 24.03 x86_64 WSL 的 Linux Process 后端为实现和验收目标。macOS 保留独立的 Seatbelt 后端。以下缺项留待取得原生 macOS 测试环境后开发和验证。

| 项目 | 当前状态与待办 |
|---|---|
| Policy v1 端到端执行 | `policy check` 和协议注册可以校验完整声明。内置 macOS profile 要求私有进程、IPC 和主机名视图，Seatbelt 无法完整落实这些要求，因此会在启动业务载荷前拒绝。后续需明确 macOS 可表达的隔离意图及能力报告，验证可执行策略和不支持策略两条路径。 |
| 文件系统 | Seatbelt 有文件规则翻译和启动 helper。仍需验证端到端的同路径授权、只读与拒绝、链接和路径变更、临时目录清理。Linux 的私有挂载视图和嵌套拒绝实现属于 Linux 后端。 |
| 身份与权限 | 跨 UID/GID 的 `dedicated_user` 无执行支持。`capabilities.linux`、Linux 的 NNP 和 seccomp ABI 规则按平台能力区分。后续需核对普通用户的身份、环境、cwd、umask 和继承描述符。 |
| Python Executor | Seatbelt 只提供捕获型新进程的后端路径，Executor 的单次 Worker 尚未接入。后续需验证用户代码、脚本和导入前的隔离，以及超时、取消和回收。 |
| TTY 与任务回收 | 公共 v1 CLI 未提供交互式 PTY。Seatbelt 回收合同是进程组，脱离进程组的后代缺少 Linux cgroup v2 的整棵任务树保证。 |
| 原生运行与发布物 | 需在原生 macOS 主机编译嵌入式 Seatbelt 探测、运行原生测试并验证部署产物。交叉编译证据仅覆盖构建检查。 |

原生构建和现有测试入口见[部署说明](deployment.md#native-macos-build)。平台机制放在各自后端 crate 中，共用协议、Policy 和 Core 接口见[当前架构](architecture-current.md)。
