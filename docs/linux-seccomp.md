# Linux seccomp 规则与验证

`hypershell` 使用随 Runtime 发布的 Linux v6.18 原生 ABI 登记表。x86_64 使用 `common`、`64`。AArch64 使用 `common`、`64`、`renameat`、`rlimit`、`memfd_secret`。两张表分别有 383、325 个编号，按内核表的 syscall 名称精确匹配。保留已经登记但可能由目标内核返回 `ENOSYS` 的编号。升级表时同时审查新增编号、更新内部规则 revision 并运行下列验证。 [x86_64 编号表](https://raw.githubusercontent.com/torvalds/linux/refs/tags/v6.18/arch/x86/entry/syscalls/syscall_64.tbl) · [通用编号表](https://raw.githubusercontent.com/torvalds/linux/v6.18/scripts/syscall.tbl) · [AArch64 ABI 选择](https://raw.githubusercontent.com/torvalds/linux/v6.18/arch/arm64/kernel/Makefile.syscalls)

过滤器先核对 audit 架构，再在 x86_64 检查 x32 ABI 标记和历史编号范围。命中架构或 ABI 守卫固定 `KILL_PROCESS`。通过守卫的未登记编号或表内空洞默认返回 `ENOSYS`，已登记编号继续接受后续规则。准备时探测内核是否支持 `KILL_PROCESS`。

普通拒绝统一使用策略动作 `errno`（`EPERM`）或 `kill_process`。编译时合并固定、预设、可信策略及 Job 的无条件拒绝编号。只有未命中普通拒绝的兼容规则返回 `ENOSYS`，其余已登记调用由本层 `ALLOW` 交给内核处理。解释报告分别列出规则来源、附加项的 ABI 映射状态和对兼容回退的覆盖条件。

## 固定规则、预设和兼容项

表内各 ABI 编号与 syscall 名按相同顺序对应。无对应编号的架构使用其实际原生接口。

| 规则 | Syscall | x86_64 | AArch64 | 条件及理由 |
| --- | --- | --- | --- | --- |
| 固定普通拒绝 | `mount`、`umount2`、`pivot_root`、`chroot`、`open_tree`、`open_tree_attr`、`move_mount`、`fsopen`、`fsconfig`、`fsmount`、`fspick`、`mount_setattr`、`open_by_handle_at`、`name_to_handle_at` | 165、166、155、161、428、467、429、430、431、432、433、442、304、303 | 40、39、41、51、428、467、429、430、431、432、433、442、265、264 | 保留启动时建立的挂载树、进程根目录和同路径授权边界。 |
| 固定普通拒绝 | `quotactl`、`quotactl_fd`、`acct`、`nfsservctl`、`lookup_dcookie` | 179、443、163、180、212 | 60、443、89、42、18 | 限制宿主文件系统管理、审计配置及保留的旧核接口。 |
| 固定普通拒绝 | `swapon`、`swapoff`、`reboot`、`sethostname`、`setdomainname`、`kexec_load`、`kexec_file_load`、`init_module`、`finit_module`、`delete_module` | 167、168、169、170、171、246、320、175、313、176 | 224、225、142、161、162、104、294、105、273、106 | 限制系统级状态、内核镜像和模块操作。 |
| 固定普通拒绝 | `unshare`、`setns` | 272、308 | 97、268 | 禁止载荷建立或加入不同的 namespace，线程和子进程另由 clone 参数规则约束。 |
| 固定普通拒绝 | `setuid`、`setgid`、`setreuid`、`setregid`、`setresuid`、`setresgid`、`setfsuid`、`setfsgid`、`setgroups` | 105、106、113、114、117、119、122、123、116 | 146、144、145、143、147、149、151、152、159 | 可信启动阶段安装并核验任务身份，载荷和后代保持这条身份边界。 |
| 固定普通拒绝 | `ptrace`、`process_vm_readv`、`process_vm_writev`、`process_madvise`、`process_mrelease`、`pidfd_getfd`、`pidfd_send_signal`、`tkill` | 101、310、311、440、448、438、424、200 | 117、270、271、440、448、438、424、130 | 限制跨进程追踪、内存操作、FD 转移和外部线程信号。 |
| 固定普通拒绝 | `perf_event_open`、`bpf`、`userfaultfd`、`keyctl`、`add_key`、`request_key`、`io_uring_setup`、`io_uring_enter`、`io_uring_register` | 298、321、323、250、248、249、425、426、427 | 241、280、282、219、217、218、425、426、427 | 限制系统级观测、共享内核状态及异步调用接口，保留对隔离边界的直接控制。 |
| 默认普通拒绝 | `setsid` | 112 | 157 | 默认拒绝以维持 Job 会话和回收边界。可信策略可在 `[syscalls]` 中设置 `allow_from_default = ["setsid"]`，仅解除这条固定拒绝。显式附加拒绝、PID namespace 和 cgroup 约束仍然生效。 |
| 固定普通拒绝 | `personality` | 135 | 92 | 固定受支持的进程 ABI 和执行域。 |
| 固定普通拒绝 | `ioperm`、`iopl` | 173、172 | 无、无 | x86_64 限制直接硬件端口权限，AArch64 无对应接口。 |
| 默认普通拒绝，非交互 | `setpgid` | 109 | 154 | 可用 `allow_from_default` 显式授权。交互任务在安装过滤器前建立私有会话。 |
| 固定参数拒绝，设备节点 | `mknod`、`mknodat` | 133、259 | 无、33 | 限制字符及块设备节点，保留普通文件类型。AArch64 仅提供 mknodat。 |
| 固定普通拒绝，截断补偿 | `truncate`、`ftruncate` | 76、77 | 45、46 | Landlock ABI 小于 3 且需要补偿时限制直接修改长度。P0 Linux Process 同路径只读挂载已在挂载层保障，计划中关闭补偿。 |
| 固定参数拒绝，截断补偿 | `open`、`openat` | 2、257 | 无、56 | 需要补偿时拒绝 O_TRUNC。AArch64 仅提供 openat。 |
| 固定参数拒绝，namespace 标志 | `clone` | 56 | 220 | 保留普通线程及子进程创建，禁止修改 namespace 边界。 |
| 固定参数拒绝，信号目标 | `kill`、`rt_sigqueueinfo`、`tgkill`、`rt_tgsigqueueinfo` | 62、129、234、297 | 129、138、131、240 | 保护 Runtime、Template 和不适用的群组或全局信号目标。非交互和私有会话分支保持各自的 Job 控制。 |
| 固定参数拒绝，限制目标 | `prlimit64`、`sched_setparam`、`sched_setscheduler`、`sched_setaffinity`、`sched_setattr` | 302、142、144、203、314 | 261、118、119、122、274 | 仅允许操作调用者自身，保护 Runtime 及 Template 的线程。 |
| 固定参数拒绝，目标类型及目标 | `setpriority`、`ioprio_set` | 141、251 | 140、30 | 调用者自身的进程选择器及默认目标值才能继续检查。 |
| 固定参数拒绝，异步信号 | `fcntl` | 72 | 25 | 拒绝更改异步所有者、信号和启用 O_ASYNC。 |
| 固定参数拒绝，终端及异步信号 | `ioctl` | 16 | 29 | 拒绝 TIOCSTI、TIOCLINUX、FIOASYNC、FIOSETOWN、SIOCSPGRP。 |
| 参数拒绝，网络或 Unix 控制 | `socket`、`socketpair` | 41、53 | 198、199 | 显式离线策略约束地址族，并保留固定对端的 Unix stream/seqpacket 进程间通信。可信 profile 可以另外声明 [socket 创建限制](#socket-创建限制)。 |
| agent-default、code-execution 普通拒绝 | `kcmp` | 312 | 272 | 基础工作负载无需比较跨进程内核对象。 |
| code-execution 普通拒绝 | `memfd_create`、`memfd_secret` | 319、447 | 279、447 | 代码执行预设进一步收紧匿名、内存支持的文件描述符。依赖 memfd 的工作负载需选择 agent-default。 |
| 兼容 ENOSYS | `clone3` | 435 | 435 | BPF 无法检查 clone_args。让 libc 回退到受参数检查的 clone。 |
| 兼容 ENOSYS，截断补偿 | `openat2` | 437 | 437 | 仅截断补偿开启时提供对旧 openat 的回退，便于检查 O_TRUNC。 |

## 系统调用例外

`syscalls.allow_from_default` 只撤销所列调用的默认拒绝。下表是完整的支持名单。参数检查、架构检查和内核权限继续生效。与 profile 自己的 `additional_deny` 冲突时配置无效，Job 仍可追加拒绝。

只添加工作负载实际需要的调用。

**旧配置迁移**　删除 `syscalls.session_control`，旧键即使为 false 也会触发校验错误。原值为 true 时在已有 `allow_from_default` 中追加 `"setsid"`，原值为 false 时无需追加。若已有同名显式拒绝，保留拒绝并省略对应授权。仅需要调整进程组的任务可单独添加 `"setpgid"`。两项均需要时使用 `allow_from_default = ["setsid", "setpgid"]`。旧审计中的 `rule=session_control` 是拒绝规则标识，不是配置键。

显式放行不保证调用成功，内核仍检查调用方身份和 capabilities。`setfsuid`、`setfsgid` 的内核接口在成功或权限检查失败时都返回原文件访问身份；验证是否改变身份须再次读取实际值，不能套用 `setuid` 的 `EPERM` 判断。默认 Seccomp 拒绝仍按配置的拒绝动作处理。

| 类别 | 支持的名称 |
|---|---|
| 会话和进程组 | `setsid`、`setpgid` |
| 用户身份 | `setuid`、`setreuid`、`setresuid`、`setfsuid` |
| 组身份 | `setgid`、`setregid`、`setresgid`、`setfsgid`、`setgroups` |
| 进程比较和内存管理 | `kcmp`、`process_madvise`、`process_mrelease` |
| 文件系统配额和挂载树 | `quotactl_fd`、`open_tree_attr` |

未登记的原生 ABI 编号由过滤器返回 `ENOSYS`。下面的片段只为 `kcmp` 声明默认拒绝例外，合入已有的 `[syscalls]` 表。

```toml
[syscalls]
allow_from_default = ["kcmp"]
```

这些选项同时适用于 CLI 和 SDK，记录在准备报告和有效策略摘要中。

## Socket 创建限制

`syscalls.sockets` 对 `socket()` 和 `socketpair()` 的地址族及类型施加参数限制。可以配合继承外层网络或显式离线策略使用。离线策略、syscall 预设和内核权限继续生效。配置继承网络时的目的地址仍由外层网络控制。

```toml
[syscalls.sockets]
allowed_families = ["unix", "inet", "inet6", "netlink"]
deny_inet_raw = true
deny_legacy_inet_packet = true
```

`deny_inet_raw` 拒绝 IPv4 和 IPv6 的 `SOCK_RAW`，`deny_legacy_inet_packet` 拒绝旧式 IPv4 `SOCK_PACKET`。

## 验证

- 两张 ABI 表检查编号排序与名称唯一性，并验证每个原生固定规则、预设与兼容项都能映射。例 `openat` 在 x86_64 为 257，在 AArch64 为 56。`open` 仅登记于 x86_64。
- 经典 BPF 解释测试覆盖已登记普通调用、固定拒绝、未知编号和空洞，以及 x32/兼容架构优先级。两种普通动作都检查基线及 Job 附加拒绝覆盖 `clone3`/补偿 `openat2` 与参数拒绝。
- 内核过滤器测试覆盖原生架构的正常运行和架构不匹配时的进程终止。真实 `/bin/sh` 工作负载在两个预设下运行命令替换。使用独立子进程验证 `memfd_create` 在 agent-default 可用，在 code-execution 返回 `EPERM`。
- Job 重合测试验证来源在报告中分别呈现，相同 syscall 仅计入一次有效规则摘要。
