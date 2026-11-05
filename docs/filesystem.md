# 文件系统后端

## 当前状态

Linux 的 `filesystem::prepare` 直接分派 plain/scratch；没有 PlainBackend/WorkspaceBackend 类型。workspace 策略值仍返回 Unsupported。macOS 当前仅支持其 Seatbelt scratch/private 组合，不继承下文 Linux Landlock 保证。两平台副本与逐文件 commit/discard 的设计、独占前提及部分恢复语义尚未实现。

## 接口与 plain

`filesystem::prepare` 在不受限制的父进程中生成 `PreparedFilesystem`，保存有效只读/可写授权根和工作根。字段私有，只提供 getter；准备成功不是已安装隔离的证明。`LaunchPlan::compile_enforcement` 调用后端，再以其授权根实际构建 Landlock ruleset，子进程仍须完成安装和 ready/go 握手。

`PlainBackend` 保留 snapshot 的原始路径与目录所有权，不创建或删除调用方工作目录。`WorkspaceBackend` 与策略值 `fs.backend="workspace"` 留作占位，执行明确返回 `Unsupported`。scratch/private tmp 仍拒绝执行。

## scratch 生命周期

CompileContext 的 `job_scratch` 作为规范化 `job_scratch_root` 保存在不可变 snapshot 并纳入 hash。调用方为每个并行任务选择不同的、尚不存在的目录，父目录必须存在。ScratchBackend 只独占 mkdir(0700)，已存在的文件、目录或 symlink 一律拒绝且不接管/删除。相同 snapshot 可以在上次清理完成后顺序重用；并行准备同一路径拒绝。

scratch 的 writable 授权必须位于任务根内，唯一的标准设备例外是有效策略中显式声明的精确路径 `/dev/null`；其他任务根外的 writable 仍被拒绝，readonly 系统路径按策略保留。该例外不隐式增加授权、不允许 `/dev` 宽授权，项目 deny 仍可移除 `/dev/null`。Landlock 构造规则时在实际授权的固定 FD 上校验字符设备及设备号 `1:3`，校验失败则拒绝执行，见 [内核执行规则](enforcement.md)。默认 cwd 是 scratch 根。准备后的计划拥有目录 lease：未提交或编译失败时删除；fork 后标记 Active，只有进程树确认回收后才允许显式清理。回收失败保留目录并报告错误，不在后代仍可能运行时递归删除。

Landlock 对 scratch 内授权从 lease 固定的根 FD 相对打开，不按可替换的完整名字重新绑定。删除同样以 parent/root FD 与 dev/ino/uid 校验为基础，迭代遍历并用 unlinkat 删除，不跟随 symlink、不 chmod 普通文件，不递归越过设备/owner 边界。根重命名或替换会报告错误且保留替换目标。必要时用 fchmodat2(AT_EMPTY_PATH) 恢复已固定目录的 owner 权限；生产 6.6 支持该操作，旧内核/外层 filter 无法恢复时明确报告清理失败。

## private tmp

`tmp=private` 在任务根下创建 `tmp`（0700），三个环境变量 `TMPDIR`/`TMP`/`TEMP` 在合并调用方环境后强制指向该目录。两种后端都要求该路径已被 snapshot 的 writable 授权覆盖，准备过程不额外增加授权。plain/private 同样持有独占任务根，但默认 cwd 仍是宿主 workspace，退出后保留 workspace。

这是 ABI3/rootless 的目录与 Landlock 隔离，不使用 mount/user namespace，不把硬编码 `/tmp` 重定向。宿主 `/tmp`、`/var/tmp`、`/dev/shm` 根及其祖先的 readonly/writable 宽授权被拒绝，包含 canonical symlink 别名；显式授权的 workspace 子树保持原有权限，即使位于 `/tmp` 下。未获授权的宿主临时文件访问被 Landlock 拒绝。private tmp 的对象 FD 与身份也会固定，路径置换不重新授权到替换目标。


## macOS scratch 清理

macOS 在准备阶段固定新建 scratch 的父目录和根目录 FD，并记录 dev/ino/uid。进程组停止后，清理通过固定父 FD 遍历和 unlinkat，使用堆栈处理深层目录；仅对同设备、同 owner 的已核验目录恢复必要的 owner 权限，恢复时不跟随符号链接，重新打开后再次校验身份。普通文件及链接只删除目录项，不修改其内容或权限。根或子目录身份变化、跨设备/owner 边界及系统调用失败继续报告清理错误。

这只修复任务改变自有目录权限后的清理行为，不扩大 macOS 的进程组清理范围；另建 session 的后代、运行时异常死亡和恶意的外部同 UID 进程仍不在完整回收保证内。
