# CLI run / check / profile

`run` 与 `check` 共用 `execution::Runtime` 的 prepare 入口，没有复制隔离实现。内置 profile、用户 registry、显式 TOML、项目单调 overlay 均沿用 [Policy](policy.md)。默认选择 `python-code`；默认 profile 缺少 cgroup 委托时失败关闭，不自动加入降级。

## run

```bash
hypershell run -- /bin/echo ok
hypershell run --profile default -- /bin/false
hypershell run --profile python-code -- /usr/bin/python3 -I -c 'print("ok")'
hypershell run --profile ./custom.toml --workspace /path/to/project \
  --job-scratch /existing/parent/new-job --cwd /allowed/path -- /bin/pwd
```

`--` 必需且后面至少有一个非空可执行名；之后的参数按原始 `OsString` 保留，包括非 UTF-8 字节和看起来像 CLI 选项的参数。CLI 不经 shell 拼接命令。`--profile`、`--cwd`、`--workspace`、`--job-scratch`、`--project`、`--audit-log` 均放在分隔符前，未知/重复/缺值参数返回 2。可执行文件仍遵循核心 LaunchPlan 的路径解析规则。（`--audit-log` 仅 Linux 提供；macOS 未实现，传入会报 `unsupported macOS option`。）

`--workspace` 影响 `{workspace}` 展开，默认当前目录；`--cwd` 只选择载荷工作目录，不改变项目发现位置或授予文件权限。默认项目 overlay 为 CLI 当前目录的 `hypershell.toml`，显式 `--project` 必须可读。scratch 后端默认 cwd 为任务根，plain 后端沿用既有工作目录规则。

未给 `--job-scratch` 时，在宿主 `TMPDIR`（未设置则系统临时目录）的规范化父目录下用内核随机数选择唯一、尚不存在的路径。父路径的各级目录必须由 root/当前 uid 所有，组/其它用户可写目录必须有 sticky bit。选择路径不创建目录；实际目录由后端独占创建、核对身份并清理。显式 scratch/private tmp 路径也必须尚不存在，且父目录已存在；已有目录拒绝且不删除。自定义 plain/host-tmp 策略的路径存在性与所有权仍由该后端约定决定，CLI 不接管它们。

执行顺序为编译 snapshot → probe → Runtime prepare → 写出 ProbeResult/PolicyApplied 及实际降级/残留审计 → execute → 确认 Started → wait/reap → ResourceLimit/Exited → 回放输出 → shutdown。准备后的审计失败会先 `PreparedJob::discard`，不提交载荷；准备资源清理失败返回 125。统一 JSONL 默认写 stderr，`--audit-log PATH` 则仅追加审计到文件；stdout 只保留载荷字节。stderr 也包含警告、载荷原始 stderr 和异常终止原因，不能作为纯 JSONL 审计文件使用。运行中审计的管道背压不阻塞信号转发/PTY；文件保护、字段和失败语义见 [Audit](audit.md)。

非交互执行的 stdin 是 `/dev/null`；stdout/stderr 由 Runtime 按合计字节预算捕获，确认进程树回收后分别回放，不承诺两路时间顺序或实时输出。对 `process.interactive=true` 的 profile 自动使用独立控制 PTY，要求 stdin/stdout 都是终端；实时转发输入、合并输出和窗口大小，退出恢复终端。没有可将非交互策略放宽为交互的开关。timeout、memory、pids 和输出预算从 profile 继承，不提供可放宽它们的 CLI 参数。详见 [交互 Guard 与手工清单](pty.md)。

信号处理器仅记录原子标志；主线程通过 Runtime 转发 SIGINT/SIGTERM/SIGWINCH。非交互 INT/TERM 给载荷一秒处理时间，再兜底终止并回收，返回 130/143。交互 INT 只送当前前台组，shell 保持可用；TERM 仍在一秒后兜底清理。SIGHUP/终端断连触发 TERM 和回收；输出端已失效时返回基础设施错误。执行前取消会显式 discard；任务结束后的输出回放及执行前审计也可在满管道时取消。FIFO/字符输出重开独立非阻塞文件描述，socket 使用单次非阻塞 send，不改调用者共享的 OFD flags。永久输出错误和清理故障返回 125。

| 情况 | 退出码 |
|---|---|
| 载荷正常退出 | 原退出码，包括 `/bin/false` 的 1 |
| 载荷被信号终止 | 128 + signal |
| 策略 timeout | 124 |
| 内部、输出预算、输出 I/O 或清理错误 | 125 |
| 策略拒绝、Unsupported、exec 权限拒绝 | 126 |
| 可执行文件缺失 | 127 |
| 非交互 CLI 收到 SIGINT / SIGTERM 并完成清理 | 130 / 143 |
| CLI 收到 SIGHUP 并完成清理且输出端可用 | 129 |
| 参数无效 | 2 |

OOM 等核心退出码与原因以 [Lifecycle](lifecycle.md) 为准。CLI 自身被 SIGKILL 后的完整托管回收不在当前实现保证内。

## check 与 profile

> **平台差异**：`profile list/show/validate/init` 子命令和 `--audit-log` 选项**仅 Linux 提供**。macOS 仅支持 `check`/`run`/`serve`（Seatbelt 后端），不接受 `--audit-log`，也不提供 `profile` 子命令。

```bash
hypershell check --probe-only --json
hypershell check --profile python-code --json
hypershell check --profile ./custom.toml --job-scratch /existing/parent/new-check
hypershell profile list --json        # 仅 Linux
hypershell profile show python-code   # 仅 Linux
hypershell profile validate python-code --json   # 仅 Linux
hypershell profile init my-agent --from python-code   # 仅 Linux：生成可编辑用户 profile
```

`--probe-only` 保留纯探测语义：完成即 0，不判断策略可执行性。`profile validate` 只编译逻辑快照，不要求 namespace/Landlock/cgroup，不创建执行资源。

profile `check` 先探测和编译，再经 Runtime 准备 namespace 计划、按模式选择的 Landlock ruleset、seccomp BPF、cgroup 限额、scratch/private tmp。`/bin/true` 仅作为诊断计划的参数，绝不执行。准备成功后显式 discard 并 shutdown；不会给 CLI 安装限制。能力探测在独立子进程中实际安装基础机制；检查会临时创建并释放受管目录/叶子，选定路径必须满足真实执行前提。它不验证某个未来载荷的兼容性，也不保证未来启动时能力不变。

JSON 保留 `scope="policy_check"`、`policy_compiled=true` 和逻辑快照的 `enforcement="pending"`，增加：

| 字段 | 含义 |
|---|---|
| `execution_policy_compiled` | 已获得实际计划的内核编译报告；准备失败为 false |
| `execution_enforcement` | 独立的 `KernelEnforcementReport`，包括 filesystem_isolation、`directory_grants_recursive`、每个目录 grant 的 `nested_mount_count`、Landlock 模式/实际启用状态/原因和实际 ABI3 上限；未成功为 null |
| `enforcement_installed` / `workload_executed` | 均为 false |
| `preparation_error` | 准备或释放失败的 stage/error/exit_code；无错误为 null |
| `assessment` | 实际准备结果的判定；清理失败也为 FailClosed |

清理失败时已经发生的编译仍如实保留为 true，不能只看该字段判断成功。`Ready`/`Degraded` 返回 0，能力/策略/Unsupported 拒绝为 126，基础设施/清理/审计/输出故障为 125。不支持的 workspace、restricted、UnixHost 和必需 supervisor 会在真实准备时拒绝，不能因单独 probe 成功报告 Ready。交互 profile 的 check 创建并 discard 私有 PTY，不要求外部 TTY，仍不执行载荷。

`check` 同样支持 `--audit-log PATH`；有效策略无论 Ready/Degraded/FailClosed 均记录 PolicyApplied，但安装/执行标志为 false，不伪造 Started/Exited。`check --probe-only` 仅记录 ProbeResult。审计和报告输出均可被信号取消；日志错误不会在恢复 handler 后重新进入普通阻塞 stderr。

`serve --stdio` 提供 SDK 的私有控制服务；详见 [proto=2 协议与服务生命周期](protocol.md)。内部任务 run/wait/kill/list/inspect/forget 接口保留。一次性 `run` 的任务不注册到该服务。

## 未实现能力

执行生命周期由具体 `Runtime` 提供，文件系统准备直接分派 plain/scratch；不保留预留后端 trait 或空实现。workspace、必需 NEW_LISTENER/supervisor 仍明确拒绝，不自动降级。不提供热更新、外部审批或 broker 实现。
