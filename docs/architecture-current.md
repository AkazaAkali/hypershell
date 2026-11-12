# Hypershell 当前实现架构

> 依据仓库当前代码（`crates/hypershell-core`、`crates/hypershell`、`python/hypershell`、`profiles/`）绘制，反映**已实现**的边界，不包含已移除或尚未落地的方案。
>
> 配套静态图：[architecture-current.svg](architecture-current.svg)。

## 1. 一句话结构

- **两套入口，一个内核**：`hypershell run`（Agent Guard）与 Python SDK（Exec Sandbox）都调用同一份 Rust Runtime。
- **两个 crate**：`hypershell-core` 是机制库（策略编译、能力探测、强制执行、执行生命周期）；`hypershell` 是 CLI / 控制面二进制。
- **两种执行后端**：`ExecBackend`（`clone3 + execve`，一次性进程）与 `ZygoteBackend`（Linux Python 模板池，用于 `Executor`）。
- **Linux 基础边界**：user/mount namespace + seccomp + cgroup v2，按模式叠加 Landlock；macOS 走原生 Seatbelt。
- **一条 IPC**：SDK 通过私有 `proto=2` 长度前缀 JSON stdio 调用 `hypershell serve --stdio`。

## 2. 分层架构

```mermaid
flowchart TB
    subgraph Entry["入口层（不在 TCB）"]
        CLI["CLI · crate hypershell<br/>run / check / learn / profile / serve --stdio"]
        SDK["Python SDK · python/hypershell<br/>Sandbox · Executor · Result · client"]
        Prof["策略预设 profiles/*.toml<br/>python-code · agent-base · macOS 变体"]
    end

    subgraph Bin["crate hypershell — Rust 单二进制 / 控制面"]
        Cmd["命令解析与分发<br/>main.rs · linux_main.rs · run_cmd · check · learn · profile_cmd"]
        Serve["私有 stdio 服务<br/>serve --stdio（proto=2 帧）<br/>cli_control · connection · pty"]
        RTEntry["共享 Runtime 入口<br/>Runtime::run / prepare / execute / wait · pool_ensure · shutdown"]
        Audit["审计<br/>AuditSink · JSONL 事件"]
    end

    subgraph Core["crate hypershell-core — 机制库（不依赖 CLI / Python）"]
        Pol["policy + capabilities<br/>PolicyCompiler（TOML 单调合并）→ PolicySnapshot<br/>Capability Probe → Assessment（fail-closed · namespace 必需 / Landlock 模式 / degrade）"]
        Exe["execution<br/>Runtime · ExecBackend<br/>Launcher 线程（唯一 fork 点）· Pools · Job 注册表"]
        Enf["enforcement<br/>plan（LaunchPlan）· launcher · child<br/>namespace · landlock · seccomp · cgroup · capture · terminal · reaper"]
        Xcut["跨切面<br/>filesystem（plain / scratch / workspace）· network · unix<br/>protocol（IPC schema）· control（Controller）"]
    end

    subgraph Backends["执行后端 ExecutionBackend"]
        EB["ExecBackend<br/>clone3(INTO_CGROUP · PIDFD) + execve（一次性子进程）<br/>用于 Agent Guard 与 Sandbox.run"]
        ZB["ZygoteBackend（Linux）<br/>python3 -I 模板 → fork spare → 每任务 SCM_RIGHTS + namespace / 可选 Landlock / seccomp 收窄<br/>用于 Executor.run(code / path / call)"]
    end

    subgraph KernelEnf["内核强制层（Linux；macOS 走 Seatbelt）"]
        LL["Namespace 文件视图<br/>Landlock 可选增强（最高 ABI3）"]
        SC["seccomp BPF<br/>默认 deny 列表"]
        CG["cgroup v2<br/>memory.max / pids.max"]
        Mac["macOS 26 arm64：Seatbelt<br/>进程组清理，无 cgroup / PTY"]
    end

    subgraph Kernel["OS 内核 / 宿主"]
        K["Linux Kernel（namespaces 必需 · Landlock 可选 · seccomp · cgroup v2）<br/>macOS XNU（Seatbelt）"]
    end

    CLI --> Cmd
    SDK -.->|"proto=2 stdio IPC"| Serve
    Prof --> RTEntry
    Cmd --> RTEntry
    Serve --> RTEntry
    RTEntry --> Pol
    RTEntry --> Exe
    Pol --> Enf
    Exe --> Enf
    Exe --> EB
    Exe --> ZB
    EB --> LL
    EB --> SC
    EB --> CG
    ZB --> LL
    ZB --> SC
    ZB --> CG
    Mac --> K
    LL --> K
    SC --> K
    CG --> K
    Xcut --> Enf
```

## 3. crate 与模块依赖

```mermaid
flowchart LR
    subgraph BinCrate["crates/hypershell（二进制）"]
        MMain["main.rs / linux_main.rs / macos_main.rs"]
        MRun["run_cmd · check · learn · profile · profile_cmd"]
        MServe["serve · cli_control · connection · pty"]
        MAudit["audit"]
    end

    subgraph CoreCrate["crates/hypershell-core（库）"]
        MPolicy["policy（compiler / source）"]
        MCaps["capabilities（probe / assessment / kernel / cgroup）"]
        MEnf["enforcement（plan · launcher · child · namespace · landlock · seccomp · cgroup · capture · control · terminal · reaper · zygote · macos）"]
        MExec["execution（mod · zygote · zygote_backend · zygote_transport · python）"]
        MFs["filesystem（scratch）"]
        MNet["network"]
        MCtrl["control（Controller）"]
        MProto["protocol（proto=2 schema）"]
        MAud["audit"]
    end

    subgraph PyPkg["python/hypershell（纯客户端）"]
        PyInit["__init__ · _runtime（校验原生 Runtime）"]
        PySandbox["sandbox.py"]
        PyExec["executor.py"]
        PyClient["client.py（proto=2 传输）"]
        PyZygote["_zygote/template.py"]
    end

    MMain --> MRun
    MMain --> MServe
    MRun --> MExec
    MServe --> MExec
    MRun --> MPolicy
    MServe --> MCaps
    MExec --> MEnf
    MExec --> MPolicy
    MEnf --> MCaps
    MEnf --> MFs
    MEnf --> MNet
    MServe --> MProto
    MServe --> MCtrl
    MAudit --> MAud
    PySandbox --> PyClient
    PyExec --> PyClient
    PyClient -.->|"stdin/stdout"| MServe
    PyZygote -.->|"被模板 exec"| MExec
    PyInit --> PySandbox
    PyInit --> PyExec
```

## 4. 执行路径

### 4.1 Agent Guard / `Sandbox.run`（ExecBackend）

```mermaid
sequenceDiagram
    participant U as 用户 shell / SDK
    participant CLI as hypershell run / serve
    participant RT as Runtime · ExecBackend
    participant LT as Launcher 线程
    participant K as Kernel

    U->>CLI: JobSpec（argv + profile）
    CLI->>RT: PolicyCompiler → PolicySnapshot(generation)
    RT->>RT: Capability Probe / LaunchPlan 编译
    RT->>LT: prepare + execute
    LT->>K: clone3(INTO_CGROUP · PIDFD)
    K-->>LT: 子进程
    LT->>K: PDEATHSIG · namespace · NO_NEW_PRIVS · 可选 Landlock · seccomp
    LT->>K: cgroup attach → go → execve(resolved)
    K-->>RT: waitid + 回收（cgroup.kill / subreaper / /proc 扫描）
    RT-->>CLI: JobResult（reason / exit_code / stdout / cleanup）
    CLI-->>U: 回放输出 / TTY
```

### 4.2 `Executor`（ZygoteBackend，仅 Linux）

```mermaid
sequenceDiagram
    participant SDK as Python Executor
    participant RT as Runtime
    participant Tpl as Template（python3 -I）
    participant Clone as Job clone

    SDK->>RT: job.run(code / path / call, profile)
    RT->>RT: 每任务编译 generation / scratch
    RT->>Tpl: 请求 fork spare
    Tpl->>Clone: os.fork
    RT->>Clone: SCM_RIGHTS（ruleset fd + sealed BPF + payload）
    Clone->>Clone: namespace / 可选 Landlock / seccomp 收窄 → 执行 → JSON stdout
    Clone-->>RT: 结果
    RT-->>SDK: JobResult（JSON only，无 pickle）
```

## 5. 模块与职责对照

| crate / 包 | 模块 | 职责 |
|---|---|---|
| `hypershell-core` | `policy` | TOML 策略编译、单调合并、不可变 `PolicySnapshot`（generation / hash）|
| | `capabilities` | 能力探测（namespace / Landlock / seccomp / cgroup / WSL2 / ptrace）与 fail-closed 评估、增强模式 |
| | `enforcement` | `LaunchPlan` 编译、Launcher 线程、namespace / 可选 Landlock / seccomp / cgroup、终端、回收（Linux）；Seatbelt（macOS）|
| | `execution` | `Runtime` / `ExecBackend` 生命周期、Job 注册表、Zygote 池与传输 |
| | `filesystem` / `network` | scratch 工作区后端；网络 / Unix socket 模式 |
| | `protocol` / `control` / `audit` | `proto=2` 帧编解码；控制面 Controller；结构化审计事件 |
| `hypershell` | `main` / `linux_main` / `macos_main` | 命令分发（run / check / learn / profile / serve）|
| | `run_cmd` / `serve` / `pty` | 前台执行与 PTY / 信号转发；私有 stdio 服务 |
| | `check` / `learn` / `profile_cmd` | 预检与能力诊断；策略草稿采样；profile 列表 / 展示 / 校验 |
| `python/hypershell` | `sandbox` / `executor` | `Sandbox.run` 与 `Executor` 公共 API |
| | `client` / `_runtime` | `proto=2` 传输；校验随包分发的原生 Runtime |
| `profiles/` | `*.toml` | `python-code`、`agent-base`、`jiuwen-swarm` 及 macOS 变体等策略预设 |

## 6. 关键边界

- **信任计算基（TCB）**：内核 + `hypershell` 二进制 + 用户显式选定的 profile。项目内 `hypershell.toml`、Agent 代码、生成代码、Python SDK 均不在 TCB。
- **fail-closed**：探测不到能力则拒绝启动，除非 profile 显式 `[degrade]`；SDK 参数只能收紧策略。
- **平台差异**：macOS Seatbelt 仅做进程组清理，无 Executor / 进程池、无 PTY、无 memory / pids 硬限制；Linux 才有完整 namespace / 可选 Landlock / seccomp / cgroup 与 Zygote 池。
- **未实现项**：独立 socket 服务与 `ps/inspect/kill` 已移除；流式输出、session / workspace commit、受限出网尚未实现。