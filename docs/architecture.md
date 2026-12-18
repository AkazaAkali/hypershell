# Hypershell 实现架构

CLI 和 Python SDK 共用 Policy v1、Core 和协议。应用入口根据构建目标注入本机后端，Core 根据已注入后端的能力选择、准备和编排任务。

| Crate | 边界 |
|---|---|
| `hypershell-exec-rules` | 跨平台的命令参数匹配、规则优先级和准入判定 |
| `hypershell-policy` | 严格 TOML Schema、规范化声明、结构化诊断和 `document_hash` |
| `hypershell-core` | 策略注册、Job 收紧、统一后端接口、选择和门禁、有效策略摘要、任务与协议 |
| `hypershell-gateway` | 受管代理、策略求值、DNS 地址固定、TLS 处理和审计 |
| `hypershell-backend-linux` | Linux 凭证与能力探测、namespace、挂载、Landlock、seccomp、cgroup、Python Worker 和回收 |
| `hypershell-backend-macos` | Seatbelt 探测、规则和启动 helper、进程组回收 |
| `hypershell-backend-windows` | MXC 进程容器策略、PSEC 网络隔离与每任务独立的 Rust 代理监听端口、Job Object 监管与清理（独立 cargo workspace，因 MXC SDK 为 git 依赖） |
| `hypershell` | 共享命令和 stdio 服务。通过目标平台依赖装配本机后端 |

Linux 通过桥接源端口识别任务，Windows MXC 通过独立监听端口识别任务。Rust 网关保存 Tokio 运行时句柄，在该运行时注册套接字并启动监听任务，控制器负责停止监听。每个监听器最多并发处理 16 条连接，进程上限为 256。详见[网关生命周期](../crates/hypershell-gateway/README.md)。

![Hypershell 实现架构](architecture.svg)

Core 对真实命令任务先按已选 profile 检查提交的参数，再检查后端标识、最低隔离边界和必需控制。后端负责检查实际凭证和资源，将策略翻译为本机启动计划。Core 获得抽象准备句柄、能力报告和有效策略投影。准备句柄持有本机资源，只能由创建它的后端启动或释放。Core 计算摘要并编排等待、取消与结果回收。任务报告区分准备成功、实际安装和载荷启动。

Linux Process 是本阶段的普通用户执行主线。macOS 能独立探测 Seatbelt，并报告私有 namespace 等要求的支持缺口。用户声明无法由所选后端落实时，执行在启动前失败。MicroVM 名称可用于 Schema 校验和最低边界要求。

构建和验证命令见 [部署准备](deployment.md)。策略字段见 [Policy v1](policy.md)，IPC 见 [协议](protocol.md)。macOS 后续工作列在 [macOS 支持缺项](macos-support-gaps.md)。
