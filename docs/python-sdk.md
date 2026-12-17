# Python Sandbox 与 Executor

`Sandbox` 和 `Executor` 通过 [proto=3](protocol.md) 使用 `hypershell serve --stdio`。Linux 使用系统安装的 `/usr/bin/hypershell`，macOS 使用 wheel 内的 Runtime。SDK 在应用进程中校验任务参数并管理服务生命周期。macOS 当前能力见 [macOS 支持缺项](macos-support-gaps.md)。

## 安装

需要 Python 3.11 或更高版本。Linux 先安装发行版对应的 RPM 或 DEB，再在 venv 中安装同版本 wheel。Ubuntu 24.04 按部署需要安装 AppArmor 配套 DEB。完整命令见[部署说明](deployment.md#packaging-and-verification)。

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install ./dist/hypershell_runtime-0.1.0-py3-none-any.whl
```

Linux 可先导入 SDK，首次启动 Runtime 时才验证系统二进制并执行协议握手。文件缺失时抛出 `RuntimeUnavailable` 并提示系统安装命令。macOS 在导入时验证包内 Runtime。真实执行所需的委托上下文见 [cgroup 委托](cgroup-delegate.md)。

## 选择策略并执行命令

```python
from pathlib import Path
from hypershell import Sandbox

workspace = Path("/home/alice/agent-work")
with Sandbox(profile="python-code", workspace=workspace) as sandbox:
    result = sandbox.run(
        ["/usr/bin/python3", "-I", "task.py"],
        env={"TASK_ID": "build"},
        timeout=10,
        max_output_bytes=65536,
        additional_deny=["ptrace"],
    )
    print(result.returncode)
    print(result.stdout)
    print(result.document_hash, result.policy_hash)
```

用 `Sandbox.from_file("trusted.toml", workspace=workspace)` 可显式选择完整的 v1 TOML。CLI 和 SDK 共用 Rust 校验与执行计划。用 `workspace` 和 `agent_root` 提供策略引用的绝对路径绑定。Runtime 在需要时分配 `${SANDBOX_TMP}`。Linux 白名单策略会自动启动受管代理并注入代理与 CA 环境；UDP、DPU 或依赖磁盘配额的必需 `resources` 控制仍在准备阶段拒绝。

Agent 可在可信 profile 的 `[isolation]` 中分别为 `process_view`、`ipc_scope` 和 `hostname_scope` 选择 `private` 或 `inherit`。要为任务设置自定义主机名，使用 `hostname_scope = "private"` 和 `hostname = "agent-runner"`。沿用启动器的主机名视图时，使用 `hostname_scope = "inherit"` 并省略 `hostname`。`Sandbox` 和 `Executor` 都从所选 profile 读取这些设置。 [隔离视图](policy.md#隔离视图)

| 参数 | 作用 |
|---|---|
| `profile` | Runtime 注册表名称，默认为 `python-code`。 |
| `workspace`、`agent_root` | 可信调用方提供的绝对目录。仅在策略执行字段引用相应变量时必需。 |
| `argv` | 非空字符串列表或元组。Linux 和 macOS 从最终任务环境的 `PATH` 查找裸命令。Windows 按 [启动器的原生搜索规则](cli.md#windows-可执行文件查找) 查找。 |
| `cwd` | 任务起始目录。使用已授权的绝对路径或策略保留变量表达式，如 `${WORKSPACE}/project`。省略时使用策略的 `identity.working_directory`。 |
| `env` | 当前任务的字符串映射。策略在 `identity.environment` 显式固定的值受保护。 |
| `filesystem` | 可提供 `read_only`、`read_write`、`deny`、`add_read_only` 和 `add_read_write`。使用绝对路径。前两项分别替换并收窄基线授权。`deny` 追加目录及其子树的拒绝，`windows.mxc` 还支持按 glob 拒绝文件和目录。`add_*` 在收窄后追加调用方已批准的授权（见下文）。Linux 准备报告会警告不存在的拒绝目标。 |
| `capability_drop` | 附加移除的 Linux capability 名称，`ALL` 单独使用。 |
| `additional_deny` | 追加精确 syscall 名称。沿用基线的 seccomp 预设及动作。 |
| `timeout` | 执行时间上限，单位为秒，向上取整为毫秒。Linux 默认使用策略的 `wall_time`，传参只可收紧。 |
| `max_output_bytes` | stdout 和 stderr 的合计预算，协议上限为 1 MiB。Linux 同时执行策略声明的两路独立上限。 |

可信调用方可注册不同的完整 Policy 来改变基线。任务级的收紧和追加只作用于本次执行。Linux 资源限额和延期的磁盘配额参见 [Linux 资源限额](resources.md)。

### 追加授权

工具调用需要 profile 之外的路径时，Agent 先自行取得批准（询问用户或由 Auto-Mode 判断），再通过 `filesystem` 的 `add_read_only`、`add_read_write` 传入。SDK 只校验参数形状，Runtime 按原样修改本次任务的策略，不会询问。profile 的 deny 仍然优先，位于追加读写授权内的 profile 只读路径保持只读，规则见 [任务扩展](policy.md#任务扩展)。`Result.expansion` 以 `{"mode", "path"}` 字典的元组记录实际追加、且后端准备后仍保留的授权，没有追加时为 `None`。

```python
from hypershell import Sandbox

with Sandbox(profile="agent-base", workspace="/srv/work", agent_root="/srv/agent") as sandbox:
    # The Agent has already approved write access to the cache for this call.
    result = sandbox.run(["/usr/bin/make", "cache"],
                         filesystem={"add_read_write": ["/srv/agent/cache"]})
    print(result.expansion)
```

### 在 Windows 上使用绝对路径

`Sandbox.run(env={"PATH": ...})` 为新建任务设置 `PATH`。初始裸命令由 Win32 在启动器环境下查找，因此服务或其他应用启动 SDK 时，查找结果取决于该启动环境。需要稳定启动 Windows PowerShell 5.1 时，把它的绝对路径放在 `argv[0]`。下例使用已存在的本地盘工作区 `C:\work`。 [Windows CLI 查找规则](cli.md#windows-可执行文件查找)

```python
import os
from pathlib import Path

from hypershell import Sandbox

powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
with Sandbox(profile="windows-tool-execution", workspace=Path(r"C:\work")) as sandbox:
    result = sandbox.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", "Get-ChildItem"])
    print(result.exit_code)
```

在支持原生 deny-path 的 Windows MXC 宿主上，可向 `sandbox.run` 传入 `filesystem={"deny": ["C:/work/**/*.pem"]}`，限制本次任务访问准备时匹配的路径。任务级 glob 须使用本地盘符绝对路径。可在 `result.enforcement["details"]["filesystem_deny_globs"]` 查看各模式的匹配数量。详见 [Windows glob 拒绝规则](policy.md#windows-glob-拒绝规则)。

## 结果和生命周期

`Result.stdout` 和 `Result.stderr` 为 `bytes`。`Result` 还包含 `instance_id`、`generation`、`document_hash` 和 `policy_hash`。前两项共同定位注册。后两项分别标识完整声明和本次准备的有效策略。正常退出和任务超时返回结果。准备、协议和清理错误抛出 `HypershellError` 或相应子类。

`Sandbox` 在首次运行或进入上下文时启动一个自有服务。每次运行登记一份声明，并在任务确认清理后按顺序释放任务和注册。退出上下文或调用 `close()` 关闭自有服务并等待清理。连接中断时 SDK 关闭自有服务，避免重试可能已经提交的任务。未确认的清理以 `CleanupError` 报告。

## 执行 Python 任务

```python
from pathlib import Path
from hypershell import Executor

workspace = Path("/home/alice/agent-work")
with Executor(profile="python-code", workspace=workspace) as executor:
    result = executor.run(code="print(6 * 7)", timeout=5)
    print(result.stdout)
```

`Executor.from_file("trusted.toml", workspace=workspace)` 使用完整 v1 策略。`run` 接收 `code` 或 `path`。`call("module:function", {"name": "value"})` 在 Worker 中导入并调用函数，以 JSON 编码返回值。任务的文件读取、导入、工作目录、环境和初始 umask 都受本次策略约束。

`run` 和 `call` 支持任务级的 cwd、env、stdin、timeout、输出预算与策略收紧。`submit` 返回 Future，`run_async` 提供异步入口。构造函数的 `workers` 控制 SDK 的并发提交数。每次提交创建独立 Worker，`session()` 和可复用池留待后续。`[execution]` 的策略字段仍仅解析。系统解释器和 Worker 启动顺序见 [Linux Python Worker](zygote-template.md)。
