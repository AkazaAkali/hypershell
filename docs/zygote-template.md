# Linux Python Worker 与预热模板

`Executor` 通过 proto=3 提交 Python `code`、`path` 或 `call` 任务。Linux Process 每次启动一个独立 Worker。Worker 与 CLI 和 `Sandbox` 的命令任务共用 Linux 启动计划及文件系统、身份、能力、syscall、回收机制。

## 单次 Worker

1. Core 从已注册的可信策略和本次任务的收紧参数准备有效策略。Linux 后端为该任务准备独立的挂载视图和 cgroup。
2. 子进程进入私有 PID 和其余所需的 namespace，安装凭证、能力集合、工作目录、umask、NNP、Landlock 和 seccomp，清理安装阶段的描述符，完成启动握手。
3. Worker 运行受信任的系统 Python 引导代码。用户代码、脚本读取和模块导入在已安装的任务边界内发生。任务输入与引导控制数据使用独立通道。用户输出只进入有界捕获流。
4. 正常退出、超时、停止和关闭服务都经过同一回收路径。确认整棵任务进程树结束后，才释放任务 cgroup 和目录。

系统解释器入口为 `/usr/bin/python3`，由策略授权同路径访问所需解释器和库。Worker 不加载 SDK 进程的 virtualenv。任务只可使用有效策略授权的工作目录、文件和模块路径。

## 预热和复用

当前 Worker 为单次新进程。旧的 COW 模板和可复用 Worker 池未接入 Policy v1。仍可解析 `execution.*` 的完整声明，执行模型和进程池字段在 T15 再接入。proto=3 中的显式池操作继续返回 `policy_unsupported`。

SDK 用法见[Python Sandbox 与 Executor](python-sdk.md)。平台边界见[当前架构](architecture-current.md)和[macOS 支持缺项](macos-support-gaps.md)。
