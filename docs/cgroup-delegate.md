# cgroup 委托与资源限额

在当前用户的 `user@<uid>.service/` 委托树下创建每次执行独占的叶子。Runtime 留在原 cgroup，只有载荷进入受限叶子。默认拿不到合法委托就拒绝启动；不会为了通过本地测试修改系统配置或把 Runtime 手工搬进另一棵树。

## 先检查实际启动上下文

先构建原生 Runtime，再在准备启动 CLI 或 SDK 的同一个 shell 中检查。下例为 AArch64，x86_64 替换产物目录即可：

```bash
HYPERSHELL_BIN="$PWD/target/aarch64-unknown-linux-musl/release/hypershell"
cat /proc/self/cgroup
"$HYPERSHELL_BIN" check --profile python-code --workspace "$PWD" --json
```

默认 profile 应达到 `execution_enforcement.details.assessment.status = "Ready"`，且 `execution_enforcement.details.resource_limits_enforced = true`。查看 `probe.details.cgroup_writable`、`probe.details.issues` 中 `stage` 为 `cgroup` 的条目和 `preparation_error` 可区分委托探测与实际资源准备失败。`check` 会创建并释放诊断/计划资源，不运行载荷。仅运行 `check --probe-only` 返回零，或只看到 `cgroup.controllers` 中的控制器名称，都不足以证明该 profile 可执行。

当前实现要求运行时进程位于本用户 `user@<uid>.service` 委托树内：内核只允许用户管理器自身的后代进入该树——迁移与 `CLONE_INTO_CGROUP` 都要求对源/目的 cgroup 公共祖先的 `cgroup.procs` 有写权限，交互 shell 所在的 `session-*.scope` 归 root 所有，永远不满足该条件。已在合法树内且检查成功的进程无需额外包裹。

CLI 启动 run/check/serve/learn 时，若自身不在委托树内、且常规委托路径 `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service` 存在并属主为本用户，会自动经 `systemd-run --user --scope --collect --same-dir` 在用户管理器内重执行自身（`HYPERSHELL_USER_MANAGER_REEXEC` 环境变量防止循环）。`systemd-run` 缺失或用户管理器不可达时回落到原有的 fail-closed 报错。SDK 拉起的 serve 同样适用；直接链接库的调用方仍需自行处于委托树内。手动进入或调试重执行时，可用已有用户管理器启动：

```bash
systemd-run --user --wait --pipe --collect --same-dir --property=UMask=0022 -- \
  "$HYPERSHELL_BIN" check --profile python-code --workspace "$PWD" --json
# 仅在上述 profile 检查成功后，使用相同上下文执行。
systemd-run --user --wait --pipe --collect --same-dir --property=UMask=0022 -- \
  "$HYPERSHELL_BIN" run --profile python-code --workspace "$PWD" -- /bin/echo hello
```

`systemd-run --user ... /bin/true` 只验证用户管理器能启动进程，不验证可用控制器、写入权限或 Hypershell 的资源准备。`--same-dir` 保留调用时的工作目录，可信工作区绑定仍显式传入。参数语义见 [systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html)。

SDK 应包裹实际 Python 应用；仅在一个临时服务中运行检查，不会改变原 shell 或后续直接启动的应用。例如，在已安装 SDK 的 virtualenv 中运行测试，并显式保留构建工具 PATH：

```bash
systemd-run --user --wait --pipe --collect --same-dir --property=UMask=0022 \
  --setenv=PATH="$PATH" -- "$PWD/.venv/bin/python" -m pytest -q python/tests
```

| 结果 | 后续处理 |
|---|---|
| 直接检查失败，用户服务内检查成功 | 在该服务上下文启动应用/测试，无需因此修改委托 drop-in |
| `systemd-run --user` 无法连接用户管理器 | 检查登录会话和用户管理器；在容器/CI 中确认宿主确实提供受支持的 systemd 用户委托 |
| 已在 `user@<uid>.service` 下，创建叶子或控制文件读写失败 | 保留具体错误，检查委托/控制器设置，再考虑下面的管理员步骤 |
| `probe.details.cgroup_writable=true`，但 profile 准备失败 | 检查其它 blocker 或 `preparation_error`，不要将所有失败归因于 cgroup |

## 委托缺失时的管理员配置

以下是供用户或管理员自行选择的配置步骤，Hypershell 不执行这些系统变更。

普通用户需要用户管理器；可先检查 `loginctl user-status "$USER"`。如需退出登录后仍保留管理器，管理员可使用 `loginctl enable-linger "$USER"`，回退使用 `loginctl disable-linger "$USER"`；原本已启用的配置应保留。

若当前 `user@<uid>.service` 的委托确实缺失，可创建只影响本次开机的专用 drop-in，避免覆盖发行版单元：

```bash
DELEGATE_DIR="/run/systemd/system/user@$(id -u).service.d"
DELEGATE_FILE="$DELEGATE_DIR/90-hypershell-delegate.conf"
test ! -e "$DELEGATE_FILE" || exit 1
sudo mkdir -p "$DELEGATE_DIR"
sudo tee "$DELEGATE_FILE" >/dev/null <<'EOF'
[Service]
Delegate=pids memory cpu
EOF
sudo systemctl daemon-reload
```

这些设置在下一次用户管理器启动时生效。重启 `user@<uid>.service` 会影响该用户的现有服务，应由管理员在保存工作后安排，而不是测试脚本自动执行。systemd 254 及以上可按发行版配置使用 `DelegateSubgroup=init.scope`；已有该配置时不再覆盖。旧版需要由管理员保证用户管理器进程不占据负责分发 domain controller 的内部节点。

回退只删除上述专用文件，再执行 daemon-reload；不要使用会删除其它 drop-in 的整体 revert：

```bash
sudo rm -- "$DELEGATE_FILE"
sudo rmdir -- "$DELEGATE_DIR"  # 仅当目录已空；有其它配置时保留
sudo systemctl daemon-reload
```

运行时 drop-in 也会在重启后消失。需持久部署时由管理员将同样内容放到 `/etc/systemd/system/` 下的专用 drop-in，并保留对应回退步骤。委托配置语义见 [systemd.resource-control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)。

## 调用与资源行为

低层调用是 `LaunchPlan::prepare(snapshot, spec)?.compile_enforcement(&probe)?`，随后交给 `Launcher::execute`。已封装完整 Runtime，CLI `run` 与 `check` 共用此入口。`check` 准备并显式释放资源，不执行载荷；`run` 才提交执行，见 [CLI](cli.md)。

编译步骤在实际委托下创建独占叶子，写入并回读：

调用显式指定的限额不能超过策略上限。省略时，内存、进程数和 CPU 分别取策略上限与默认值中较小者。CPU 先按在线逻辑 CPU 数换算为单核百分比。

| 控制文件 | 配置 |
|---|---|
| `memory.max` | 实际内存上限（字节，按页向下取整） |
| `memory.swap.max` | 策略 `resources.swap_max` 的字节数，零表示禁用 swap |
| `memory.oom.group` | `0` |
| `pids.max` | 实际进程和线程数上限 |
| `cpu.max` | 固定 100,000 微秒周期，配额微秒为实际单核百分比乘以 1,000 |

所有控制文件在父进程配置，子进程只使用预先打开的 fd。优先 `clone3(CLONE_INTO_CGROUP | CLONE_PIDFD)`；不支持时使用 fork 语义并写已打开的 `cgroup.procs`。父进程确认附着成功与子进程 ready 后才发送 go，写入失败则终止并回收，不执行载荷。

内存和 swap 的正容量须为整页，读取到的控制值须与请求一致。编译器检查所有 cgroup2 挂载点，拒绝可写路径覆盖其父目录、挂载点或子树，避免载荷修改限额或迁出叶子。执行前也拒绝作为 stdio 继承的可写 cgroup 控制 fd；普通终端、pipe 与普通文件不受该项限制。

`plan.cgroup_path` 可在执行前检查本次计划拥有的叶子，`enforcement_report.resource_limits_enforced` 表示已准备实际 cgroup 限额。计划编译不接受调用方提供的任意 `CgroupTarget` 作为已实施限额的证明；`with_cgroup` 不允许保持旧编译状态，不能在编译后置换成无约束叶子。逻辑 `PolicySnapshot` 仍不可变，具体内核准备结果记录在 `enforcement_report`。

缺少合法委托、建叶子失败、控制文件写入或回读失败、附着失败，都会阻止 v1 任务启动。其他资源字段和待实现的磁盘配额见 [Linux 资源限额](resources.md)。

正常退出、setup 失败、取消、关闭 launcher 及错误返回都要清理独占叶子：优先 `cgroup.kill` 清除残留进程，确认 `cgroup.events` 的 `populated=0`，回收直接子进程并删除叶子。主进程先退出也不留下仍活着的后代；无需扫描或杀死同 uid 的其它 cgroup。清理失败必须报告，不能返回成功结果掩盖泄漏。

结果的 `outcome.cgroup_stats` 保存该叶子的 `memory_oom`、`memory_oom_kill` 和 `pids_max` 计数。仅当主命令因 SIGKILL 退出时，才依据非零的 `memory.events.local` 中的 kill 计数报告 `LaunchReason::Oom`，退出码 137，不把任意 SIGKILL 都当 OOM。达到 `pids.max` 时 fork/clone 由内核拒绝，事件计数反映命中；不要求主进程被信号终止。内核接口细节见 [cgroup v2 文档](https://docs.kernel.org/admin-guide/cgroup-v2.html)。

subreaper、固定进程组和 `/proc` 补扫继续用于进程回收。调用者须遵守 launcher 的独占 waitpid 契约，见 [任务生命周期](lifecycle.md)。


## 每次调用的资源限额

调用可进一步收紧配置中的限额。见[每次调用的资源限额](resources.md#per-job-memory-cpu-and-process-limits)。
