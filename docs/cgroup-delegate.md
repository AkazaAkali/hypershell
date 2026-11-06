# cgroup 委托与资源限额

在当前用户的 `user@<uid>.service/` 委托树下创建每次执行独占的叶子。Runtime 留在原 cgroup，只有载荷进入受限叶子。默认拿不到合法委托就拒绝启动；不会为了通过本地测试修改系统配置或把 Runtime 手工搬进另一棵树。

## 先检查实际启动上下文

先构建原生 Runtime，再在准备启动 CLI 或 SDK 的同一个 shell 中检查。下例为 AArch64，x86_64 替换产物目录即可：

```bash
HYPERSHELL_BIN="$PWD/target/aarch64-unknown-linux-musl/release/hypershell"
cat /proc/self/cgroup
"$HYPERSHELL_BIN" check --profile python-code --json
```

默认 profile 应达到 `assessment.status = "Ready"`，且 `execution_enforcement.resource_limits_enforced = true`。查看 `probe.cgroup_writable`、`probe.cgroup_error` 和 `preparation_error` 可区分委托探测与实际资源准备失败。`check` 会创建并释放诊断/计划资源，不运行载荷。仅运行 `check --probe-only` 返回零，或只看到 `cgroup.controllers` 中的控制器名称，都不足以证明该 profile 可执行。

当前实现要求 `/proc/self/cgroup` 的 `0::` 路径包含本用户的精确 `user@<uid>.service` 祖先。有些 SSH/CI shell 位于 `session-*.scope`，即使用户服务树的委托已配置正确，也不满足此条件；已在合法树内且检查成功的进程无需额外包裹。若 shell 不在该树内，可通过已有用户管理器启动：

```bash
systemd-run --user --wait --pipe --collect --same-dir --property=UMask=0022 -- \
  "$HYPERSHELL_BIN" check --profile python-code --json
# 仅在上述 profile 检查成功后，使用相同上下文执行。
systemd-run --user --wait --pipe --collect --same-dir --property=UMask=0022 -- \
  "$HYPERSHELL_BIN" run -- /bin/echo hello
```

`systemd-run --user ... /bin/true` 只验证用户管理器能启动进程，不验证可用控制器、写入权限或 Hypershell 的资源准备。`--same-dir` 保留项目策略发现所用的工作目录；绝对路径避免依赖服务管理器的 PATH。参数语义见 [systemd-run](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html)。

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
| `cgroup_writable=true`，profile 仍 `FailClosed` | 检查其它 blocker 或 `preparation_error`，不要将所有失败归因于 cgroup |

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

| 控制文件 | 配置 |
|---|---|
| `memory.max` | snapshot 的 `max_memory` 向下取整到内存页；未请求时为 `max` |
| `memory.swap.max` | `0` |
| `memory.oom.group` | `1` |
| `pids.max` | snapshot 的 `max_processes`；未请求时为 `max` |

所有控制文件在父进程配置，子进程只使用预先打开的 fd。优先 `clone3(CLONE_INTO_CGROUP | CLONE_PIDFD)`；不支持时使用 fork 语义并写已打开的 `cgroup.procs`。父进程确认附着成功与子进程 ready 后才发送 go，写入失败则终止并回收，不执行载荷。

内存限额不会向上取整；不足一页的值直接拒绝。编译器检查所有 cgroup2 挂载点，拒绝可写路径覆盖其父目录、挂载点或子树，避免载荷修改限额或迁出叶子。执行前也拒绝作为 stdio 继承的可写 cgroup 控制 fd；普通终端、pipe 与普通文件不受该项限制。

`plan.cgroup_path` 可在执行前检查本次计划拥有的叶子，`enforcement_report.resource_limits_enforced` 表示已准备实际 cgroup 限额。计划编译不接受调用方提供的任意 `CgroupTarget` 作为已实施限额的证明；`with_cgroup` 不允许保持旧编译状态，不能在编译后置换成无约束叶子。逻辑 `PolicySnapshot` 仍不可变，具体内核准备结果记录在 `enforcement_report`。

无合法委托时，只有显式 `degrade.allow = ["no_cgroup"]` 才允许继续；此时 memory/pids 硬限制均未生效，即使 snapshot 写有对应限额，也不能声称已执行。`assessment.status` 为 `Degraded`，包含 `NoCgroupResourceLimits` 残留和 `DegradeUsed` 审计事件，调用方必须保留并输出。没有用用户态记账补出等价硬限制。

一旦发现真实委托，后续建叶子、写限制、回读、打开控制文件或附着失败都是真实设置错误，不能再靠 `no_cgroup` 降级后无限制运行。未编译计划仍默认不可执行；restricted 网络、交互终端或必需 supervisor 继续明确拒绝，等待对应工作包。output/timeout 与 Job lifecycle 已接入，scratch/private tmp 已接入，none/host 网络已接入。

正常退出、setup 失败、取消、关闭 launcher 及错误返回都要清理独占叶子：优先 `cgroup.kill` 清除残留进程，确认 `cgroup.events` 的 `populated=0`，回收直接子进程并删除叶子。主进程先退出也不留下仍活着的后代；无需扫描或杀死同 uid 的其它 cgroup。清理失败必须报告，不能返回成功结果掩盖泄漏。

结果的 `outcome.cgroup_stats` 保存该叶子的 `memory_oom`、`memory_oom_kill` 和 `pids_max` 计数。OOM 依据实际 `memory.events.local` 中的 kill 计数报告 `LaunchReason::Oom`，退出码 137，不把任意 SIGKILL 都当 OOM。达到 `pids.max` 时 fork/clone 由内核拒绝，事件计数反映命中；不要求主进程被信号终止。内核接口细节见 [cgroup v2 文档](https://docs.kernel.org/admin-guide/cgroup-v2.html)。

在 cgroup.kill 下一层接入 subreaper、固定 pgid 与 `/proc` 补扫，显式 `no_cgroup` 时仍执行用户态 timeout/output 与组内后代回收。它们不代替 memory/pids 硬限制；ABI3 的兄弟进程信号残留继续如实记录。调用者须遵守 launcher 的独占 waitpid 契约，见 [Lifecycle](lifecycle.md)。
