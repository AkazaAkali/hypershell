# Hypershell 当前实现架构

CLI 和 Python SDK 共用 Policy v1、Core 和协议。应用入口根据构建目标注入本机后端，Core 根据已注入后端的能力选择、准备和编排任务。

| Crate | 边界 |
|---|---|
| `hypershell-policy` | 严格 TOML Schema、规范化声明、结构化诊断和 `document_hash` |
| `hypershell-core` | 策略注册、Job 收紧、统一后端接口、选择和门禁、有效策略摘要、任务与协议 |
| `hypershell-backend-linux` | Linux 凭证与能力探测、namespace、挂载、Landlock、seccomp、cgroup、Python Worker 和回收 |
| `hypershell-backend-macos` | Seatbelt 探测、规则和启动 helper、进程组回收 |
| `hypershell-backend-windows` | MXC 进程容器策略、Job Object 监管与清理（独立 cargo workspace，因 MXC SDK 为 git 依赖） |
| `hypershell` | 共享命令和 stdio 服务。通过目标平台依赖装配本机后端 |

```mermaid
flowchart LR
    SDK["Python Sandbox / Executor"] -->|"proto=3 stdio"| App["hypershell CLI / serve"]
    App --> Core["hypershell-core"]
    Core --> Policy["hypershell-policy"]
    App -->|"Linux 目标"| Linux["hypershell-backend-linux"]
    App -->|"macOS 目标"| Mac["hypershell-backend-macos"]
    App -->|"Windows 目标"| Win["hypershell-backend-windows"]
    Linux -->|"实现 Backend"| Core
    Mac -->|"实现 Backend"| Core
    Win -->|"实现 Backend"| Core
```

Core 先检查后端标识、最低隔离边界和必需控制。后端负责检查实际凭证和资源，将策略翻译为本机启动计划。Core 获得抽象准备句柄、能力报告和有效策略投影。准备句柄持有本机资源，只能由创建它的后端启动或释放。Core 计算摘要并编排等待、取消与结果回收。任务报告区分准备成功、实际安装和载荷启动。

Linux Process 是本阶段的普通用户执行主线。macOS 能独立探测 Seatbelt，并报告私有 namespace 等要求的支持缺口。用户声明无法由所选后端落实时，执行在启动前失败。MicroVM 名称可用于 Schema 校验和最低边界要求。

构建和验证命令见 [部署准备](deployment.md)。策略字段见 [Policy v1](policy.md)，IPC 见 [协议](protocol.md)。macOS 后续工作列在 [macOS 支持缺项](macos-support-gaps.md)。
