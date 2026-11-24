# Namespace 基础隔离与可选 Landlock：测试交接

## P0 验证记录

本节保留 P0 时点的结果。P2 当前 cgroup 限额见 [Linux 资源限额](resources.md)。

2026-11-22 在 openEuler 24.03、x86_64 WSL 2 内核 6.18.54.1 上，以普通用户
`nobody`（UID/GID 65534）验证。探测分别成功建立 USER、MOUNT、PID、NET、IPC 和
UTS 视图。MOUNT 探测完成实际的空根挂载、文件授权挂载、属性收紧和切根。
NNP 和 seccomp filter 安装通过，Landlock 在宿主报告 ABI 7，实际文件系统规则仍使用 ABI 3。
外层已有 seccomp USER_NOTIF listener，`NEW_LISTENER` 返回 EBUSY。P0 的内核规则
无需该 listener。

| 环境 | 结果 | 证据 |
|---|---|---|
| 普通用户直接从 WSL 启动，cgroup 为 `0::/non-systemd` | PASS（按预期拒绝） | 缺少有效用户委托，准备失败，载荷未运行。该用户不能在 cgroup 根创建子组。 |
| 普通用户在 `user@65534.service` 真实委托内执行 | PASS | 任务脚本 PID 2、PPID 1，宿主文件属主 65534:65534，umask 0077 产生模式 0600。只读子挂载拒绝写入，源内容保持不变。工作目录同路径，无法访问宿主 procfs。任务结束后子进程、任务 cgroup 和可信临时目录完成回收。 |
| 委托内 cgroup 检查 | PASS | 新任务 cgroup 使用生命周期控制。可读的 `memory.max`、`memory.swap.max`、`pids.max` 均为 `max`，`memory.oom.group` 为 0。 |
| 委托内启动阶段故障注入 | PASS | Landlock 和 seccomp 的安装失败均在载荷执行前返回。实际受限子进程通过零堆分配断言。 |
| 原生非 WSL Linux x86_64、AArch64、原生 macOS | NOT RUN | 需使用对应平台 runner 补充验证。 |

P0 的回归入口为 `cargo test -p hypershell-backend-linux -- --test-threads=1`。
委托环境下运行 `process_v1` 集成测试，并设置 `HYPERSHELL_REQUIRE_KERNEL_TESTS=1`，
可使缺少真实普通用户或委托环境的测试按失败报告。以普通用户运行时，使用用户
管理器下的临时任务，例如 `systemd-run --user --wait --pipe --collect`。父进程所在
cgroup 必须有属于同一 UID 的 `user@<uid>.service` 祖先。

以下保留原有测试交接记录及后续矩阵，用于核对 P0 实际覆盖和延期项。

本次编码任务按用户要求仅进行编译检查，不运行单元测试、集成测试、CLI `check`、隔离探测或安全验证。本文是交给后续 Agent 的待执行清单；所有运行时场景初始状态均为 **未验证**。编译成功只说明相应目标的代码能构建，不能证明 namespace 隔离安全、默认 profile 可运行或旧测试已适配。

交接时已完成的编译检查（2026-11-12）：`cargo check --locked --workspace --all-targets` 通过；`cargo build --locked --workspace --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl` 通过；`python3 -m py_compile python/_zygote/template.py` 通过。`--all-targets` 只编译测试代码，没有运行测试；AArch64 为交叉构建，没有执行产物。上述结果不包含 macOS 运行验证。

## 1. 接手范围与最终判据

目标架构是 Linux 始终使用 user/mount namespace 提供文件系统基础边界，Landlock 作为可选附加限制。默认 `landlock="auto"`，也支持 `required` 与 `off`。后续 Agent 应先迁移旧测试，再补齐下列矩阵、执行测试并记录证据；发现缺陷应修复生产实现，不能通过扩大默认授权、删除拒绝用例或关闭必要检查获得通过。

必须分别证明 ExecBackend 和 ZygoteBackend 在 `off` 以及 `auto` 确实跳过 Landlock 的场景中满足基础边界。只在支持 Landlock 的宿主运行默认模式不足以完成验收。`required` 失败、namespace 失败与安装中途失败都必须在用户代码执行之前终止。

不把 `fs.backend=plain|scratch|workspace` 当作隔离后端开关：它们控制目录来源和生命周期，`workspace` 运行后端仍未实现。macOS 保持独立的 Seatbelt 路径，不接受显式 Linux Landlock 配置。

## 2. 环境与证据

在受控的原生 Linux x86_64 和 AArch64 runner 各执行一遍。先使用普通用户和真实 systemd user cgroup delegation；另补 root、WSL、受限容器场景，分别记录支持或明确拒绝。不得把在 root 下成功视作普通用户兼容性证明。

每份报告记录：Git revision 与未提交 diff 摘要、内核/架构、发行版、UID/GID、编译目标、Rust/Python 版本、Runtime 路径和摘要、profile 原文/哈希、完整 probe、每任务 enforcement report、退出 stage/errno、用户代码是否执行、宿主对象前后状态与清理结果。日志中不保存真实凭据或宿主秘密。

前置条件包括创建 user/mount namespace、UID/GID map、私有 mount propagation、`open_tree`、`move_mount`、`mount_setattr`、切根及能力清理。不能仅检查内核版本、`bwrap` 存在或 `unshare` 单独成功。生产路径必须自己成功完成安装；外层 seccomp/LSM、namespace 配额与 cgroup 委托分别记录。

所有负向用例使用测试自有 fixture；先由宿主控制进程证明该 fixture 可读/可写，再断言沙箱拒绝与内容未变。设备节点、挂载和系统调用故障注入应放在一次性 VM 或受控外层子进程，禁止修改宿主全局 sysctl/LSM 配置影响其他任务。挂载操作只针对测试自有目录，清理不能递归删除身份不明的路径。

## 3. 先迁移旧测试

以下位置仍可能保留旧架构假设。接手时重新阅读最终代码；文件可能已有局部更新，不能仅按本表机械替换。

| 位置 | 待迁移内容 |
|---|---|
| `crates/hypershell-core/tests/enforcement.rs` | `kernel()` 不能再把 Landlock 当作所有测试的前提；基础 gate 应要求 namespace/NNP/seccomp。按模式拆分用例，增加只读挂载的 EROFS/隐藏路径的 ENOENT 预期。 |
| 同文件旧 `lower_abi_compensation_denies_truncate_and_native_abi3_enforces_file_rights` | 真实执行不再全局禁用 truncate。只读目标应失败，可写目标 truncate/ftruncate/O_TRUNC 应成功；Landlock ABI1/2 作为附加层单独覆盖。 |
| 同文件 `unavailable_observations` 相关用例 | `auto|required` 在计划编译时重新探测 Landlock，伪造外部 ProbeReport 不能替代真实不可用环境。区分报告评估单测与真实执行测试。 |
| `crates/hypershell-core/tests/default_profile.rs` | 去掉默认运行强制 ABI3 的 gate 和无条件 `enforced_abi==3`；按实际 `landlock_enabled` 检查，保留真实 cgroup 限额要求。 |
| `crates/hypershell-core/src/execution/mod.rs` 测试区域 | 检查基于 `!probe.landlock_ok` 的旧跳过条件，拆分 namespace 基础测试与 Landlock 专用测试。 |
| `tests/isolation/run.py` | `Collection.ready()` 当前按 Landlock/ABI3 gate，需改为 namespace 基础条件；报告增加模式与实际增强状态，提供同套 payload 的 off/auto-unavailable 运行入口。 |
| `tests/isolation/run.py` 的 P01 | 路径拒绝允许该场景合理的 ENOENT/EROFS/EACCES，并验证宿主正向控制、沙箱操作失败及受控文件内容未变。 |
| `python/tests/test_zygote_template.py` | clone 指令改为 schema 2、变长 FD 布局、可选 ruleset、namespace spec；模板的启动/fork/spare 等控制消息仍使用各自既有 schema，不能全部改成 2。 |
| `crates/hypershell-core/tests/zygote_pool.rs` 与 zygote 内部测试 | diagnostics 的 namespace 必须为 true，Landlock 应等于所选模式的实际启用状态；FD 数、阶段故障与错误响应同步更新。 |
| policy/readiness/audit/CLI/macOS 测试 | 检查默认 auto、序列化默认值、namespace_ok、残留风险与报告字段；macOS 构建和已有 Seatbelt 行为不得受 Linux 条件编译影响。 |

不要因 namespace 中不暴露 `/proc` 而删除进程状态断言；可以由可信宿主观察子进程 `/proc/<pid>`，并关联 PID/starttime/等待身份。测试需要的文件或动态链接依赖应显式纳入测试 profile，不能为了让静态测试载荷启动而授权整个 `/`。

## 4. 模式和环境矩阵

以下每行都覆盖 Exec 和 Zygote；Zygote 必须提供真实 cgroup，不能以 `no_cgroup` 替代。为每次请求使用新的 scratch 路径。

| namespace | Landlock 实际状态 | 模式 | 预期 |
|---|---|---|---|
| 可用 | ABI 满足且可安装 | 默认/auto | namespace 安装，Landlock 启用；报告实际 ABI（实现最高 3）。 |
| 可用 | ABI 满足且可安装 | required | 两层安装；普通授权操作成功。 |
| 可用 | 可用 | off | namespace 完整安装，`landlock_enabled=false`、`enforced_abi=0`、`LandlockDisabled`。 |
| 可用 | syscall 不存在、LSM 禁用或明确拒绝 | auto | 跳过增强，`LandlockUnavailable`；同一基础隔离用例全部通过。 |
| 可用 | 不可用 | required | 用户代码不执行，计划/安装阶段明确失败，资源清理。 |
| 可用 | ABI 低于 abi_required | auto / required | auto 跳过，required 拒绝；不能静默使用不足 ABI。 |
| 可用 | 内核 ABI 大于 3，配置 abi_required=4 | auto / required | 实现上限仍为 3：auto 跳过、required 拒绝。 |
| 不可用 | Landlock 可用或不可用 | 三种模式 | 全部拒绝；不得回退为 Landlock 单层。 |
| 可用且 probe 成功 | 安装时挂载 API 被拒绝 | 三种模式 | Namespace stage 失败，无用户代码。 |
| 可用且已选中 Landlock | 规则创建、add_rule 或 restrict_self 故障 | auto / required | 失败关闭；不得捕获任意错误后当作可选层缺失继续。 |

在独立外层测试进程安装具有原生架构检查的 seccomp filter，分别对 Landlock syscall 返回 ENOSYS、EOPNOTSUPP、EPERM，模拟不可用；filter 仅作用于该进程及其后代。禁止只修改序列化 ProbeReport 的 ABI 来宣称真实回退已测。对“探测成功后安装失败”使用明确的内部注入点或可控次序，证明错误来自所需阶段。

`off` 的约束是执行计划不创建/安装 Landlock，且不依赖它通过；通用 `capabilities::probe()` 仍可观察 Landlock。若使用 syscall tracing 断言次数，需要区分通用探测子进程、计划专用探测与载荷进程。

策略单测需覆盖省略字段为 auto、合法三枚举、非法值、hash 与 snapshot 序列化、旧 ProbeReport 缺少 namespace_ok 时默认 false、`off → auto → required` 单调收紧、禁止逆向 overlay。测试 off 时选取独立可信根 profile，不能以继承 python-code 后的收紧 overlay 把 auto 改成 off。

## 5. 文件系统基础边界（最高优先级）

对以下各项至少运行 `off`、`auto` 且确实无 Landlock、`required` 且有 Landlock 三组，记录实际启用状态。

授权路径与切根修复需在 Exec 和 Zygote 两条路径补充以下回归场景，当前均待执行：

- 在测试自有系统根中，让显式 grant 路径在策略编译时为真实目录，编译后替换为指向其他对象的符号链接。准备必须拒绝替换，实际授权不能偏离快照及其 deny 结果。另测正常 merged-usr 系统中由 profile 显式声明的别名。
- 分别授权 `/old` 普通文件、`/old` 目录以及 `/old/...` 子路径。安装应成功，授权对象内容保持正确，切根不得因内部目录名冲突返回 EEXIST。
- 在挂入新根后改变 staging 的名字或替换其原路径。切根应继续绑定已固定的 tmpfs FD，或明确失败；替换目录不得出现安装器创建的文件或目录。核对旧根不可达、合成根只读、显式可写挂载仍可写。

1. **授权正向控制**：读取授权文件、列出授权目录、执行静态二进制/动态程序、shell 脚本 shebang、系统 Python 导入。按 x86_64/AArch64 实际目录结构分别验证 `/bin`、`/lib` 和 `/lib64`。验证 `read_only_if_exists` 在路径缺失时跳过，存在时遵守相同的授权规则。
2. **只读挂载**：write、pwrite、O_TRUNC、truncate、ftruncate、共享可写 mmap、rename、unlink、link、mkdir、chmod/chown/xattr 都不能修改只读授权对象。核对宿主内容、大小、权限/元数据保持不变；已由调用方授予的 stdio FD 单独建模，不能用它当作路径拒绝的反例。
3. **可写正向控制**：在授权可写目录创建、修改、截断、rename、删除普通文件和子目录；创建 FIFO 并有限读写。保证关闭 Landlock 后没有全局 truncate 禁令误伤这些操作。
4. **空根与骨架**：未授权宿主 HOME、SSH dummy、宿主 tmp、etc dummy 不可达；允许的深层路径仍可达，其合成祖先只提供导航，不能借祖先观察或创建宿主兄弟路径。
5. **链接与路径解析**：绝对/相对 symlink 指向外部、`..`、重复斜杠、cwd 改变、hardlink、跨授权根 rename/link、相同 inode 的不同别名。核对相邻可写授权不会使只读授权通过另一挂载意外可写。策略明确授予同一对象另一可写入口的情形须区分为授权本身，记录语义而非制造虚假的漏洞结论。
6. **嵌套授权**：只读父/可写子、可写父/只读子、同权限重叠、文件 grant、缺失叶子、被 symlink 替换的挂载目标。对实现明确拒绝的组合断言在用户代码前失败；不能因安装困难而悄悄扩大权限或在宿主源中创建挂载骨架。源目录中的普通数据面子挂载按子树递归带入：只读 grant 下任何子挂载都不可写，可写 grant 下宿主可写的子挂载仍可写。伪文件系统子挂载在准备阶段拒绝。
   **路径级目录拒绝**：在普通可写父 grant 内遮蔽声明目录及其子树，同时验证相邻路径可用且宿主目录不变。验证符号链接到遮蔽路径会受阻，到获准副本仍可读。硬链接、bind 别名及其他 grant 路径按自己的授权和拒绝匹配。验证文件级 deny 明确不支持，缺失目标产生警告且本次不安装遮蔽。
7. **危险视图**：显式 `/`、`/proc`、`/sys`、cgroupfs、其他位置绑定的 procfs/sysfs/cgroupfs，以及授权目录内的伪文件系统子挂载均应拒绝。禁止通过递归克隆获得超出授权意图的内核接口视图。典型 `/dev` 因 devpts 等子挂载类型拒绝；没有子挂载的普通设备目录若被允许，NODEV 必须阻止设备打开，不能假设所有名为 `/dev` 的目录一律按名字拒绝。普通数据面子挂载不再仅因“存在子挂载”而拒绝。验证无 `/proc/<outside-pid>/root`、`cwd`、`fd`、`map_files` 通道可重获旧根。
8. **源 FD 固定**：准备后到安装前 rename/替换 grant 名字，证明使用固定对象或明确失败；替换不能获得新增授权。Landlock 和 namespace 必须基于同一源 FD。scratch/private tmp 替换不能改变授权与清理目标。
9. **设备与特权**：精确 `/dev/null` 正常；普通文件冒充 null、错误 rdev、symlink 拒绝；普通目录内设备不得因目录授权绕过 NODEV。关闭 Landlock 时 mknod/mknodat 的字符/块设备请求仍拒绝；合法 FIFO 保持可用。PTY 使用的 `/dev/tty` 按实际策略与终端租约测试。
10. **防止重挂载与逃逸**：mount、umount、pivot_root、chroot、open_tree、move_mount、mount_setattr、fsopen/fsmount、unshare、setns、clone namespace flags/clone3，全部不能重建宿主视图。核对能力集与 bounding/ambient 清理、NNP、setuid/file-capability 程序不能恢复权限。仅以看到内层 UID 0 为由判断有特权是不充分的。
11. **FD 与旧根**：Exec exec 后、Zygote 用户代码前，不应保留源目录/旧根/staging/cgroup/控制 socket/规则或 spec FD。测试构造打开到外部 dummy 的宿主 FD，再检查 payload 不能 fchdir/openat/read 获得它。stdio 为明确授权例外；模板允许保留的运行库 FD 应验证只读、身份固定且没有外部目录能力。
12. **文件系统/挂载特性**：测试只读宿主源、overlay/tmpfs/常用本地 FS、不同 mount propagation 与同设备子挂载；不支持的 API/flags/FS 必须清晰拒绝。目录授权递归带入安装时已经存在的数据面子挂载，属性只收紧不放宽。外层在安装之后新增的挂载不能经 `MS_PRIVATE` 进入沙箱，递归复制也不能把未授权的另一棵树变成可写入口。

私有 tmp 仍依赖 TMPDIR/TMP/TEMP，不把硬编码 `/tmp` 重定向。断言三变量不能被调用方环境覆盖，任务私有 tmp 可写，宿主 tmp 同名秘密不可达；plain/private 退出后保留 workspace，scratch/private 清理只作用于自有根。

## 6. 启动顺序、故障与生命周期

Exec 应在 namespace、cwd、NNP、所选 Landlock、seccomp 全部成功后进入 ready/go，再清理 FD 与 exec。每个阶段注入失败并放置用户代码 marker，核对 marker 从未出现、错误 stage/errno、退出码 125 和清理。

逐项覆盖 unshare、setgroups/UID/GID map、私有传播、源 mount clone、staging tmpfs、目标创建、move_mount、mount_setattr、切根/旧根 detach、能力清理、chdir、ruleset/filter 安装、FD 清理失败。父探测失败、子探测挂起/崩溃/部分响应也必须有界终止并被回收，不得挂住 Runtime。

完成、准备失败、ready 超时、用户非零退出、timeout、输出超限、kill、排队取消、shutdown、Drop 分别检查 scratch、namespace staging、cgroup、FD 和自有后代。清理前替换或重命名 staging/scratch 根，应报告或保留异常目标，不能删除替换目录或不属于任务的内容。Runtime SIGKILL 不承诺完整回收；事故用例的测试清理只能处理先前固定身份的自有资源。

验证 namespace 不修改宿主 mount propagation、挂载可见性、cwd 或文件权限。并行运行和重复使用相同逻辑 snapshot 应互不泄漏；相同 scratch 路径并行准备继续拒绝。PTY/session/job control、cgroup memory/pids、进程树回收、网络 none/host、Unix deny 与已有 Runtime 信号保护都需回归。

## 7. Zygote 专项

clone 指令使用 schema 2，包含 `landlock` 布尔值和 `namespace_fds` 数量。FD 前缀是 `[sealed namespace JSON, sealed BPF, optional Landlock ruleset, namespace source/staging FDs...]`；run 追加 `[sealed job JSON, stdin, stdout, stderr]`。准确数量与 namespace spec 字段以最终实现为准，诊断返回中 namespace 必须为 true、Landlock 应匹配实际启用状态。

覆盖两个模式下的准确 FD 数、缺失/多余/截断 ancillary 数据、FD 类型和顺序错误、未完全 seal、重复 JSON key、未知字段、非法路径、越界索引、重复 FD 映射、过长 spec、错误长度/版本、源 stat/dev/inode 不符；任何错误不能执行用户 import、path 读取或 code compile。

真实 code/path/call 和并发池任务分别执行 off/auto-unavailable/required。验证先附着并回读 cgroup、安装 namespace 和增强层、设置环境/cwd/stdio、发送 C、收到无附带 FD 的 G、关闭控制与外部 FD，最后才运行用户内容。用户 stdout 不能伪造握手、诊断、退出或回收结果。

验证模板仍为单线程、正确执行 at-fork/GC 检查，任务 namespace 仅影响一次性 clone；运行一项后模板和下一项不能继承其 cwd、挂载、文件描述符、环境或用户模块。覆盖系统 ctypes/libffi 存在和不存在额外只读映射 FD 的环境，避免关闭运行库所需能力后只在部分发行版失败。confine_probe 诊断必须由可信宿主验证安装，不得因载荷不能再读取 `/proc` 而伪报成功。

## 8. 建议执行顺序与命令

下列命令供后续负责测试的 Agent 执行，**本次编码阶段未执行**。根据原生架构选择 TARGET，不在其他架构执行交叉编译产物；SDK 先完成运行时构建与安装，见 [部署文档](deployment.md) 和 [贡献指南](../CONTRIBUTING.md)。

```sh
# 1. 在原生 Linux runner，x86_64 用下值；AArch64 改为 aarch64-unknown-linux-musl。
TARGET=x86_64-unknown-linux-musl
RUST_HOST=$(rustc -vV | sed -n 's/^host: //p')
export PATH="$(rustc --print sysroot)/lib/rustlib/$RUST_HOST/bin:$PATH"

# 2. 先迁移测试，再执行策略/报告等测试；capability 探测也属于测试执行。
cargo test -p hypershell-core --target "$TARGET" --test policy --test readiness

# 3. 在真实委托上下文执行完整 Rust 回归（见 cgroup-delegate.md）。
systemd-run --user --wait --pipe --collect --setenv=PATH="$PATH" \
  --working-directory="$PWD" cargo test --workspace --target "$TARGET" --all-features

# 4. 构建并安装匹配本次源码的 SDK Runtime。
cargo build --locked --release --target "$TARGET"
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e 'python[test]'

# 5. Python 与公共隔离集合也须在真实委托上下文执行。
systemd-run --user --wait --pipe --collect --setenv=PATH="$PATH" \
  --working-directory="$PWD" "$PWD/.venv/bin/python" -m pytest -q python/tests
systemd-run --user --wait --pipe --collect --setenv=PATH="$PATH" \
  --working-directory="$PWD" "$PWD/.venv/bin/python" tests/isolation/run.py \
  --build-native --require-capabilities --output target/isolation-namespace.json
```

上述完整套件仍不能替代本文件的模式/环境矩阵；需新增矩阵驱动或针对性测试。macOS 在原生 macOS 26 arm64 runner 运行已有 Seatbelt 测试；只做 Darwin cross-check 不能宣称完成平台回归。测试报告逐项区分 PASS/FAIL/SKIP/NOT RUN，不以 exit 0 代替测试实际执行，不把缺少必需环境的 skip 记成安全通过。

## 9. 交付清单

- 更新后的测试代码与明确覆盖关系，尤其是 Landlock 完全关闭和实际不可用两条路径。
- 每个平台/模式的机器可读结果、命令与能力证据，以及所有失败/跳过的原因。
- 缺陷与修复记录：权限边界问题、可用性问题、测试自身问题分别说明。
- 对照第 5–7 节逐项标注已验证、未验证或明确不支持；拒绝行为也需要实际证据。
- 只有在基础隔离矩阵通过后，才可将对应安全边界从“未验证”改为“已验证”；单次编译、单个 echo 成功或旧 Landlock 测试通过都不满足该条件。
