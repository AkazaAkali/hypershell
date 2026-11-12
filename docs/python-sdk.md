# Python Sandbox 与 Executor

`Sandbox` 与 `Executor` 是 [proto=2](protocol.md) 的纯 Python 客户端，各自拥有一个包内 `hypershell serve --stdio` 子进程。`Sandbox` 执行命令，`Executor` 通过专用干净模板运行一次性 Python clone。Linux Rust Runtime 负责 namespace/可选 Landlock/seccomp、真实资源限额和进程树回收；Executor 仅在 Linux 提供。macOS 26 arm64 的 Sandbox 使用 Seatbelt，只有进程组清理，不提供 memory/pids 硬限额或 Executor/池。SDK 不在应用进程安装隔离，也不提供 PyO3/ctypes 回调或代码到 shell 的替代实现。

## 本地安装与最小调用

需要 Python ≥3.11，SDK 运行时只依赖标准库。以下构建示例为 ARM64 Linux；原生 x86_64 替换为 x86_64-unknown-linux-musl，Mac 替换为 aarch64-apple-darwin。先按 [README](../README.zh-CN.md) 安装系统依赖并设置 Linux linker PATH；在安全的源码路径中构建和暂存二进制，再创建 virtualenv 安装：

```bash
umask 0022
cargo build --release --target aarch64-unknown-linux-musl
python3 python/tools/stage_runtime.py
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e python/
```

```python
from hypershell import Sandbox

with Sandbox(network="none") as sandbox:
    result = sandbox.run(["/usr/bin/true"], timeout=2, max_output_bytes=65536)
    assert result.execution_ok and result.cleanup_completed
    print(result.stdout)  # bytes
```

`stage_runtime.py` 明确复制仓库原生 release 产物（Linux musl、macOS Mach-O）到 `python/hypershell/bin/hypershell`，用临时文件原子替换并设为可执行。可用 `--build` 先构建；存在 `--source` 参数，但它只能指向仓库固定的 `target/<native-target>/release/hypershell`，不能覆盖为任意来源路径。生成的架构相关二进制与来源记录不进入 Git。SDK 自身只找包内固定位置；缺失、不可执行、owner/mode 不安全、动态 ELF 或版本不匹配均抛 `RuntimeUnavailable`，不会搜 PATH、捆绑开发目录回退或自动下载。低层 Client 的显式绝对路径参数仍须通过同一校验，仅供受信调用，不改变 Sandbox 的包内发现规则。

`umask 0022` 只影响新建路径，不会修复已有组/其他用户可写目录。遇到权限拒绝时检查具体文件和每层祖先的属主、模式与链接，不要通过关闭校验解决；见[部署权限排查](deployment.md#trusted-build-and-installation-paths)。默认 Linux profile 还要求应用实际运行在受委托上下文中；SSH/CI 场景请先做 [cgroup 检查](cgroup-delegate.md#先检查实际启动上下文)，再用同一上下文启动 Python 应用。

导入包会校验包内文件并执行有界的 `--version` 子进程（3 秒、256 字节上限），不启动服务。`Sandbox` 构造也不启动服务，进入上下文或首次 run 才启动 `serve --stdio`，每次经已固定 FD 重新校验文件并执行，服务版本由握手校验，不再额外启动 `--version` 进程；创建后复检失败也会关闭管道、kill/wait 自有服务，清理失败报告 `CleanupError`。握手验证 proto=2、Rust 版本和所需功能集，并与 Python SDK 版本对应。默认策略需要真实 cgroup 委托和必需内核能力；缺少时拒绝，不由 SDK 自动授权 `no_cgroup`。

## API 与策略

```python
Sandbox(*, profile=None, fs_readonly=None, fs_writable=None,
        network="none", max_memory=None, max_processes=None,
        clean_env=True, unix="deny")
Sandbox.run(argv, *, cwd=None, env=None, timeout=None, max_output_bytes=None) -> Result
Sandbox.close -> None
```

| 参数 | 语义 |
|---|---|
| `profile` | None 不发送 profile，由 Rust 默认选择（当前 python-code）；registry名字直接发送；`Path`、绝对/含分隔符/`.toml`字符串作为显式文件读取UTF-8并发送source |
| `fs_readonly` / `fs_writable` | 可选路径列表，用作所选基线的收紧授权；不自动增加workspace或宿主路径 |
| `network` | none/host/restricted，默认none；只能收紧基线，当前restricted执行仍Unsupported |
| `max_memory` | 可选正字节整数，或Rust支持的单位字符串，例如`"64M"`；只能降低限额 |
| `max_processes` | 可选正整数；只能降低限额 |
| `clean_env` | bool，默认true；不能关闭基线已要求的清洁环境 |
| `unix` | deny/host，默认deny；不能扩大基线，当前UnixHost执行仍Unsupported |
| `argv` | 非空字符串列表/tuple，首项非空；UTF-8且无NUL，按参数原样执行，不经shell拼接 |
| `timeout` | 执行期限，单位秒，有限正int/float；向上取整为毫秒，None继承策略，不是等待预算 |
| `max_output_bytes` | 正整数且不超过1 MiB，stdout/stderr合计；只能收紧策略上限 |

所有 SDK 覆盖都编码为 `schema=1` TOML overlay，由 Rust 做单调合并，不在客户端静默选较小值掩盖放宽请求。服务启动目录发现的项目 `hypershell.toml` 也不能撤回。需要新文件授权、host网络或明确降级时，选择一份显式可信基线，而不是扩大默认 python-code。列表与字符串用结构化转义，避免把路径解释成TOML字段。

同一个 Sandbox 串行处理 run；每次注册新的 generation 和独占 scratch 路径，经执行、wait、确认回收后显式 job.forget/policy.forget。不会在128个注册项后耗尽，也不在同一不可变快照上偷偷换 scratch。载荷默认 cwd 是scratch，stdin为`/dev/null`；私有TMPDIR等沿用W7。没有交互输入或实时输出。并行独立执行可创建不同 Sandbox，当前每个 Runtime 的 launcher 仍串行。

默认 `python-code`（以及继承它的 `default`）还在 profile 中显式授予 `/dev/null` 读写权限，支持 Shell 后台任务、`</dev/null` / `>/dev/null` 和 Python `subprocess.DEVNULL`。这是策略授权，与传入的 stdin FD 不同；SDK 不隐式增加设备权限。scratch 只为有效策略中的精确 `/dev/null` 允许任务根外 writable，namespace 与可选 Landlock 在同一固定源 FD 上验证字符设备 `1:3`；项目 deny 仍可移除授权，其他设备和任务根外写入保持受限。

## Result 与失败

`Result` 保存二进制 `stdout`/`stderr`，不隐式解码；输出合计上限1 MiB。主要字段：

| 字段 | 含义 |
|---|---|
| `exit_code` / `returncode` | 载荷退出码，包括false=1、timeout=124、output-limit=125、exec缺失=127、证明的OOM=137 |
| `reason` | 保留Rust带kind的原因对象，不把任意信号猜成OOM或策略拒绝 |
| `timed_out` / `ok` | 原因是否 timeout；`exit_code == 0` 且清理完成（`cleanup.completed`）即为 `ok`（macOS 的进程组清理同样成立；需要完整进程树回收请用 `reaped`） |
| `job_id`、`id`、`pid` | IPC不透明任务标识、Runtime ID、可选载荷PID |
| `generation`、`profile_hash` | 实际快照标识；核对与注册/启动响应一致 |
| `elapsed`、`preparation_duration`、`queue_duration` | 秒，以Rust secs/nanos换算 |
| `max_output_bytes`、`reaped`、`state_history` | 实际预算、确认回收与状态历史 |
| `cgroup_stats`、`enforcement` | 终态事件及真实ABI补偿、降级、残留报告 |

正常非零退出和timeout返回Result，不抛CalledProcessError。准备/策略/控制面拒绝抛 `HypershellError`，保留 `code`、`exit_code`、`details`。绝对缺失可执行路径通常是exec 步骤的Result127；PATH 查找步骤的裸名称缺失可能是执行前的异常127。无效本地参数在发送前抛TypeError/ValueError，连接仍可使用。

传输或嵌套结果格式错误为 `ProtocolError`；未确认回收或服务清理失败为 `CleanupError`，不能仅凭载荷退出0当成功。`reaped=false`的结果会附在清理异常details中。成功结果的状态、二进制字节预算和世代标识也进行检查，保留真实执行证据。

macOS 已启动任务的完整后代清理无法确认；可通过 `except CleanupError as error` 中的 `error.details["result"]` 查看已观察到的退出原因和输出。`cleanup.completed` 仍为 false，scratch 会保留；后续关闭错误会作为异常注释保留。若启动或收集本身失败，可能不存在可恢复的执行结果。

## 关闭、取消与传输边界

`close` 幂等，未启动时不会创建服务；关闭后不能复用。它不持run的大锁，可以从另一个线程关闭正在等待的run。客户端先关闭私有stdin使服务EOF shutdown，最长等待5秒；仍未退出则SIGTERM再等5秒；最终不得不SIGKILL时只确认服务进程已wait，并抛CleanupError，明确不能证明载荷树清理完成。重复close会保留清理失败，不会在第二次调用假称成功。

失去IPC确认可能意味着任务已提交，因此请求从不自动重发；SDK异常会关闭整个自有服务，触发Rust回收未知任务。KeyboardInterrupt也先走清理再传播。上下文退出会关闭服务；没有init_fn/work_fn或在Python应用地址空间内的sandbox fork回调。

客户端每请求有10秒传输期限，job.wait单次服务等待最长1秒并循环，不影响策略执行期限。stderr由后台线程持续排空，只保留最后64 KiB诊断，避免日志堵住服务；与载荷结果stderr分开。关闭和原始FD读写受短生命周期锁保护，避免跨线程关闭后操作已复用的描述符。帧上限8 MiB，拒绝截断、非法长度/UTF-8/JSON、错误关联id/握手/响应类型；协议错误不触发宽松回退。

## Executor 与一次性 clone

SDK 的 Python ≥3.11 声明不代表客户端 virtualenv 决定模板版本：Executor 固定使用系统 `/usr/bin/python3 -I -S`，需要 CPython 的 `os.fork`、`os.register_at_fork` 和 `gc.freeze` 行为。部署时记录 `/usr/bin/python3 --version`，并对实际发行版构建运行模板/Executor 集成测试。`ctypes`/libffi 的资源行为取决于解释器构建，不能把某个构建的额外 FD 问题泛化为所有 Python 3.14 都不可用，也不能仅凭版本号宣称已验收。

```python
Executor(*, profile="python-code", workers=2)
Executor.run(*, code=None, path=None, timeout=None) -> Result
Executor.call(fn, args, *, timeout=None) -> Result
Executor.submit(*, code=None, path=None, fn=None, args=None, timeout=None) -> Future
await Executor.run_async(**kwargs) -> Result
Executor.close -> None
```

```python
import json
from hypershell import Executor

with Executor(workers=2) as executor:
    result = executor.run(code="print('hello')", timeout=2)
    assert result.ok and result.stdout == b"hello\n"
    result = executor.call("json:loads", {"s": '{"answer": 42}'})
    assert json.loads(result.stdout) == {"answer": 42}
    future = executor.submit(code="print(6 * 7)")
    assert future.result().stdout == b"42\n"
```

构造只检查本地参数；进入上下文、首次 run/call 或 Future 实际执行时启动自有 Runtime，验证 handshake 的 zygote feature，并通过 `pool.ensure` 建立真实模板和 spares。`workers` 必须为1–32整数，默认2，限制该池运行与空闲 clone 的总槽位。每个 clone 只执行一个任务，退出后不回池，之后补充干净 spare。SDK 进程只启动独立 Rust 服务；模板经干净 exec 创建，任务不继承 SDK 的 Python 堆、线程、密钥或模块状态。

`run` 必须且只能选择 `code` 或 `path`。`code` 为 UTF-8 字符串，可以为空；`path` 接受字符串或 PathLike，并按 SDK 调用者 cwd 转为绝对路径。路径文件不在 SDK 预读，在 clone 安装约束后读取和编译。`call` 的 fn 为 `package.module:qualified_function` 字符串，各段限 ASCII Python 标识符；args 必须是 JSON 对象，展开为关键字参数。args 在排队前复制，拒绝 callable、非字符串 key、非有限浮点数和其它非 JSON 对象；不会 pickle 或序列化会话。

函数返回值编码为一行 JSON 放入 `Result.stdout`，可由调用方 `json.loads(result.stdout)` 读取；导入和函数调用期间的 Python `print` 转到 stderr。code/path 保留普通 stdout/stderr，包括通过二进制流写出的原始字节。`sys.exit`、语法错误、用户异常和不可 JSON 序列化的返回值产生普通 Result；控制/准备/协议/清理错误仍抛 HypershellError。stdout 中的用户内容不能替代可信启动确认或实际退出状态。

每个 Executor 任务重新注册编译 generation 和独占 scratch，完成后依次释放 job/policy。`timeout` 与 Sandbox 一样以秒计，只能收紧策略；stdout/stderr 仍受策略和1MiB传输上限的合计预算约束。Rust 先核对 clone 父身份、附着并回读真实逐任务 cgroup，再通过 `SCM_RIGHTS` 传 sealed namespace 计划、sealed BPF、可选 ruleset、固定 namespace FD、sealed JSON payload 和三项 stdio FD。payload 的 cwd/env/workspace/job 总序列化长度最多65,536字节。clone 只在 namespace、no-new-privileges、可选 Landlock、seccomp 安装成功后发送私有准备标记；收到 Runtime go 后关闭控制 FD，再导入/读取/编译用户内容。失败退出125且不进入用户代码。Rust 沿用共同 Runtime 状态、限额、timeout、kill、进程组和 adopted child 回收，并以实际 wait 结果确认退出。

Executor 的 `profile` 支持 registry 名称与显式 TOML 路径，路径按与 Sandbox 相同规则读取为可信 source；没有隐式增加权限的选项。默认 python-code 不授予 workspace 文件读取；`run(path=...)` 和用户模块导入通常需要显式可信 profile 授予相应 readonly 路径。`fs_readonly` 等 Sandbox 覆盖不能当作给默认策略增加读取权限的手段。执行时 workspace、cwd 和 path 父目录加入 clone 的 sys.path，但仍受 namespace 与可选 Landlock 约束。解释器固定为系统 `/usr/bin/python3 -I -S`，不继承 SDK 应用 sys.path/PYTHONPATH，也不自动加载其 virtualenv/site-packages。只支持非交互、清洁环境与真实 cgroup；不接受 no_cgroup 降级替代。

`submit` 返回 `concurrent.futures.Future`，用最多 workers 个 SDK 调度线程并发提交同一 Runtime；直接多线程调用 run/call 也受同一槽位约束。`run_async` 是 `asyncio.to_thread(self.run, ...)` 薄包装；取消 asyncio 等待本身不表示已杀死沙箱任务，需要停止时关闭 Executor。`close` 幂等，取消尚未开始的 Future，通过服务 shutdown 停止并回收运行/排队任务，随后关闭模板池；普通调用会等调度线程退出，Future 回调内调用 close 避免等待自身。协议/清理失败使自有服务关闭，不重试可能已提交的任务。关闭后不能复用；`session` 仍明确抛 NotImplementedError。

## 跨语言契约维护

`Client` 的必需功能集从其请求/响应表派生；响应类型由 Client 统一校验，Sandbox 保留 job_id、generation、profile_hash 和结果字段检查。服务与 CLI 共用 Rust 的默认 profile 常量，SDK 不再重复指定默认名字。

`Result.stdout` / `stderr` 仍为 `bytes`；proto=2 在线路上使用带填充的标准 Base64，拒绝旧整数字节数组、非法编码和解码后超出合并预算的结果。Linux / macOS 共用该编码及最多 2 ms、按剩余期限收紧的 poll；HUP 后继续保留并排空实际 FD，避免空转与尾部丢失。
