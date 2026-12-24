# Guard PTY / 信号

```bash
# 在真实终端、已获得 systemd cgroup 委托的会话中运行。
hypershell run --profile agent-base --workspace /path/to/project -- /bin/bash --noprofile --norc -i
```

## 标准输入输出模式

CLI 在 stdin、stdout、stderr 都连接终端时选择交互启动。任一路使用管道、普通文件或 `/dev/null` 时，CLI 按非交互方式运行，通过管道捕获输出。SDK 后台任务应关闭交互请求。显式输入和输出预算由现有入口传递。PTY 设备可见性由[设备视图](filesystem.md#linux-设备视图)单独控制。

交互任务建立自己的会话。非交互任务默认沿用启动器的会话，并建立独立进程组。仅在获得真实终端后才按交互规则编译过滤器。管道回退按非交互规则执行。两项调用均可按名称显式授权，附加拒绝优先。继承 PID 并选择外层资源模式时的启动要求见[只读继承 procfs](policy.md#只读继承-proc)。

## 终端与预算

父进程以 O_NOCTTY 打开独占 master，用 TIOCGPTPEER 固定 slave，全部内部 FD 至少为 3 且 CLOEXEC。master 独立非阻塞，不更改调用者的共享 OFD flags。子进程在安装 filter 前使用原始 syscall 建立 `setsid`、stdio dup、`TIOCSCTTY` 和初始前台组；保留零堆分配、ready/go 和错误报告协议。

CLI 保存外部 termios，在执行前启用 raw mode，按有界批次轮询输入和输出。退出、超时、输出预算命中、输出错误及取消路径均经 Runtime 清理并尝试恢复原 termios。重开 stdin/stdout 前核对访问权限和设备身份，不能把只写 stdin 升级为可读。实际断连后外部终端可能已无法恢复；仍须清理载荷。SIGKILL 无法运行恢复逻辑，不在此保证内。

Runtime 是 PTY master 的唯一读取者。输出在 `JobResult.stdout` 合并保存，`stderr` 为空；实时镜像由 `TerminalIo.read_output(max)` 取出，CLI 不再重放最终 stdout。镜像和结果各自最多保留累计输出预算内的字节，读取镜像不会重置额度。PTY 行规可能把 LF 转为 CRLF；程序也可用 stty 改变行规。超时和输出超额仍执行完整 kill/reap，不因实时显示放宽限额。

## 信号与回收

| 输入/信号 | 行为 |
|---|---|
| 终端 Ctrl+C / Ctrl+Z | Linux 下，CLI 将按键转交私有 PTY。默认设置下，Ctrl+C 向前台进程组发送 SIGINT（中断），Ctrl+Z 发送 SIGTSTP（暂停）。两者都不会启动 CLI 的清理倒计时 |
| CLI 收到 SIGINT | 交互时转发给私有终端的前台组，非交互时转发给固定任务组。一秒后任务仍未退出则清理整个任务，清理成功后返回 130 |
| CLI 收到 SIGTERM | 转发任务/前台组，最多一秒后兜底清理整个任务，正常完成清理返回 143 |
| CLI 收到 SIGWINCH | 交互同步行列，内核通知私有前台组；非交互通过 Runtime 转发 WINCH |
| SIGHUP/外部终端断连 | 请求 TERM/清理；可报告时返回 129，终端 I/O 或恢复失败返回 125 |

如果前台程序忽略 SIGINT，按 Ctrl+C 可能无法结束它。要终止整个任务，可在另一终端确认本次 `hypershell run` 的 PID，执行 `kill -TERM <CLI_PID>`。

信号处理器只记录原子标志，转发及回收在普通线程完成。`JobHandle.signal` / `Runtime.signal` 仅接受 INT/TERM/WINCH，执行前请求保留到 exec 确认后再送出；不是任意 kill 接口。`terminate(Killed/Revoked)` 仍是立即回收请求，不包含一秒 CLI 宽限。

非交互任务默认保持固定 PGID。交互过滤器默认拒绝 `setsid`，允许同私有 SID 内 `setpgid`，供 shell 建立前后台作业。回收优先 cgroup.kill，无任务 cgroup 的私有会话按 SID 清理。保留未回收 root 身份锚定 SID；动态前台组按 SID/PGID 校验并经稳定 pidfd 逐进程转发，不在检查后向可能被复用的动态数字 PGID 群杀。固定 root PGID 有锚定身份才使用 killpg。外层禁止 pidfd API 时，动态组转发可能失败并报告 125；清理仍可逐层收养后代，使用自有未回收孩子的稳定数字 PID 回退。不会抢收宿主无关孩子。

交互组信号继续拒绝 `kill(-1)`、Runtime PID 及负 Runtime PGID。嵌入者在 Runtime 使用期间不得改变编译策略时的宿主 PGID；同 uid 其它正 PID 信号仍是 ABI3 的已知残留。其余 wait、subreaper、procfs 契约见 [Lifecycle](lifecycle.md)。

## 嵌入与诊断

交互 JobSpec 必须有 `terminal=Some(TerminalIo::new(rows, cols)?)`；非交互 JobSpec 禁止提供 PTY，避免绕过 snapshot。TerminalIo 的 clone 指向同一单次 capability；prepare 成功后不能复用到第二个任务。prepare 失败、prepared discard/drop、正常执行和 Runtime drop 均释放 slave 并标记 finished。

`write_input` 可能短写或 WouldBlock，调用方负责重试；`read_output(max)` 仅取已捕获字节；`resize` 更新窗口；`is_finished` 表示 transport 结束。不要在 finish 前把无输出当作 EOF。`check` 可以在没有外部 TTY 时创建/discard 私有 PTY 做真实资源预检，不执行载荷。当前 IPC/SDK 无终端传输，交互 profile 明确拒绝，不能静默降为捕获模式。

## 本地复现

将以下路径替换为构建输出中的实际测试二进制：

```bash
systemd-run --user --wait --pipe --collect \
--setenv=HYPERSHELL_REQUIRE_PTY_CGROUP=1 \
/absolute/path/to/debug/deps/pty_cli-<hash> --nocapture
systemd-run --user --wait --pipe --collect \
--setenv=HYPERSHELL_REQUIRE_TERMINAL_CGROUP=1 \
/absolute/path/to/debug/deps/terminal-<hash> --nocapture
```

## 交互式 Guard 手工清单

- [ ] 在已委托会话和安全 workspace 启动上述 bash 命令，确认无 job-control 警告，`test -t 0 && test -t 1 && test -t 2` 成功。
- [ ] `sleep 30` 时 Ctrl+C，回到 prompt，继续 `echo ok`；Ctrl+D 或 exit 正常退出，外部 echo/输入恢复。
- [ ] 缩放窗口并运行 `stty size`，行列与外部一致；长行编辑、方向键和终端编辑器显示正常。
- [ ] `sleep 30` 后 Ctrl+Z，使用 jobs/bg/fg，再 Ctrl+C；后台作业具有独立组，退出 shell 后无残留。
- [ ] 从另一终端给 wrapper 发 INT/TERM，验证前台语义、退出码及清理；断开 SSH/关闭终端后检查进程、scratch、cgroup 叶子均消失。
- [ ] 自定义收紧 timeout/output budget 后触发限制，检查 124/125、终端恢复和无残留；确认 agent-base 的 host 网络残留警告仍可见。
