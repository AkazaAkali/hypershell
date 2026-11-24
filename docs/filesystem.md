# 文件系统后端

## 当前状态

Linux 的 `filesystem::prepare` 直接分派 plain/scratch；没有 PlainBackend/WorkspaceBackend 类型。workspace 策略值仍返回 Unsupported。plain/scratch 管理目录来源与生命周期；Linux 的隔离机制统一为 user/mount namespace，并按 `landlock=auto|required|off` 选择附加限制。macOS 当前仅支持其 Seatbelt scratch/private 组合，不继承下文 Linux namespace 保证。两平台副本与逐文件 commit/discard 的设计、独占前提及部分恢复语义尚未实现。

## 接口与 plain

`filesystem::prepare` 在不受限制的父进程中生成 `PreparedFilesystem`，保存有效只读/可写授权根和工作根。字段私有，只提供 getter；准备成功不是已安装隔离的证明。`LaunchPlan::compile_enforcement` 调用后端，再固定授权对象、构建 namespace 挂载计划、按模式构建可选的 Landlock ruleset；子进程仍须完成安装和 ready/go 握手。namespace 不能建立时拒绝执行，不回退为仅有 Landlock 的路径。

plain 保留 snapshot 的原始路径与目录所有权，不创建或删除调用方工作目录。`fs.backend="workspace"` 留作占位，执行明确返回 `Unsupported`。scratch/private tmp 已接入目录生命周期与隔离计划。

## scratch 生命周期

CompileContext 的 `job_scratch` 作为规范化 `job_scratch_root` 保存在不可变 snapshot 并纳入 hash。调用方为每个并行任务选择不同的、尚不存在的目录，父目录必须存在。ScratchBackend 只独占 mkdir(0700)，已存在的文件、目录或 symlink 一律拒绝且不接管/删除。相同 snapshot 可以在上次清理完成后顺序重用；并行准备同一路径拒绝。

scratch 的 writable 授权必须位于任务根内，唯一的标准设备例外是有效策略中显式声明的精确路径 `/dev/null`；其他任务根外的 writable 仍被拒绝，readonly 系统路径按策略保留。该例外要求显式授权，且不允许 `/dev` 宽授权。若不需要 `/dev/null`，可从授权列表排除。namespace 准备时在实际授权的固定 FD 上校验设备类型与设备号，校验失败则拒绝执行；启用 Landlock 时仍使用相同授权对象，见 [内核执行规则](enforcement.md)。默认 cwd 是 scratch 根。准备后的计划拥有目录 lease：未提交或编译失败时删除；fork 后标记 Active，只有进程树确认回收后才允许显式清理。回收失败保留目录并报告错误，不在后代仍可能运行时递归删除。

隔离计划对 scratch 内授权从 lease 固定的根 FD 相对打开，不按可替换的完整名字重新绑定。删除同样以 parent/root FD 与 dev/ino/uid 校验为基础，迭代遍历并用 unlinkat 删除，不跟随 symlink、不 chmod 普通文件，不递归越过设备/owner 边界。根重命名或替换会报告错误且保留替换目标。必要时用 fchmodat2(AT_EMPTY_PATH) 恢复已固定目录的 owner 权限；生产 6.6 支持该操作，旧内核/外层 filter 无法恢复时明确报告清理失败。

## private tmp

`tmp=private` 在任务根下创建 `tmp`（0700），三个环境变量 `TMPDIR`/`TMP`/`TEMP` 在合并调用方环境后强制指向该目录。两种后端都要求该路径已被 snapshot 的 writable 授权覆盖，准备过程不额外增加授权。plain/private 同样持有独占任务根，但默认 cwd 仍是宿主 workspace，退出后保留 workspace。

private tmp 仍不把硬编码 `/tmp` 重定向；载荷应使用上述环境变量。宿主 `/tmp`、`/var/tmp`、`/dev/shm` 根及其祖先的 readonly/writable 宽授权被拒绝，包含 canonical symlink 别名；显式授权的 workspace 子树保持原有权限，即使位于 `/tmp` 下。namespace 只暴露授权对象及必要的空路径骨架，未授权宿主临时文件在新根下不可达。private tmp 的对象 FD 与身份也会固定，路径置换不重新授权到替换目标。`landlock="off"` 不改变这些基础限制。

## namespace 文件系统视图

子进程建立独立 user/mount namespace，在空根中挂载固定的授权对象，切换根并断开旧根。只读授权用只读挂载实现，可写授权保留受允许对象的写入能力；空目录骨架不授予宿主同名目录的内容访问权。目录授权覆盖其内容，宿主侧修改仍可通过这些共享对象被载荷观察到，这不是文件系统快照。

基础边界同时依赖挂载权限、放弃 capabilities、`no_new_privs`、seccomp 和执行前关闭外部文件描述符。实现拒绝无法安全表达的 grant，不允许依靠可选 Landlock 补救 namespace 漏出的路径。完整安装步骤与限制见 [enforcement](enforcement.md)，待执行的兼容性与越界检查见 [测试交接文档](namespace-testing.md)。

授权路径必须是 UTF-8 绝对规范路径；拒绝 `/`、`/proc`、`/sys` 及其子路径。对象限目录、普通文件及身份正确的精确 `/dev/null`、`/dev/tty`；scratch 的可写范围仍受前述独立约束。最多支持 245 个授权根。目录授权是安装时该路径下的整棵可见子树：准备阶段读取宿主 mountinfo，对 grant 根和每个子挂载做伪文件系统筛查（procfs、sysfs、cgroup、devpts 等）。命中或无法打开、无法 `fstatfs` 则拒绝该 grant，错误包含违规路径和文件系统类型。普通数据面子挂载递归带入。只读 grant 对克隆树递归设置 `RDONLY|NOSUID|NODEV`；可写 grant 只递归设置 `NOSUID|NODEV`，不清除宿主已有的只读标志，因此宿主上可写的子挂载在沙箱中仍可写，宿主上只读的子挂载仍只读。宽 `/dev` 在典型宿主上因 devpts 等子挂载类型被拒绝，而不是因为“存在任意子挂载”。没有子挂载的普通设备目录若被允许，仍使用 `NODEV` 阻止打开设备节点；仅精确校验过的 `/dev/null` 与 `/dev/tty` 例外，且不使用递归标志。安装对目录使用 `open_tree(OPEN_TREE_CLONE|AT_RECURSIVE)` 和递归 `mount_setattr`；文件与设备 grant 不传 `AT_RECURSIVE`。传播保持 `MS_PRIVATE|MS_REC`，宿主在安装之后新增的挂载不会进入沙箱。这不是文件系统快照，也不复制宿主挂载传播关系。筛查、递归克隆或属性设置失败都拒绝，不忽略 `EACCES`，不降级为非递归。

嵌套授权按父路径优先挂载，后续目标必须在已挂载父对象内真实存在且不经过符号链接。目标缺失或变化会使安装失败。namespace 的 staging 使用自有且权限精确为 0700 的空目录，释放时校验对象身份并非递归删除。它与任务 scratch 是不同的资源。不支持 real/effective UID 或 GID 不同的 setuid 包装启动。删除 owner 权限位的异常 umask 也会使 staging 准备失败。

显式声明的链接只能出现在授权路径的末组件。链接的最终目标必须是有效策略独立授权的目录或普通文件。链接路径及其祖先必须位于私有根的骨架上，同权限的别名通常在骨架上合成为链接。只读别名的目标受可写授权覆盖，或目标目录下有可写挂载时，Linux 在安装目录拒绝后克隆目标视图，将克隆设为递归只读，并禁止在该挂载内跟随符号链接。指向只读目标的可写别名会拒绝准备。宿主目录保持不变。配置语义见 [路径授权与符号链接](policy.md#路径授权与符号链接)。

Linux v1 中，授权树内的目录拒绝通过任务私有 mount namespace 遮蔽该目录及其子树。整个 grant 落入拒绝子树时，该 grant 不会暴露。准备阶段解析 `deny` 的符号链接。访问时由内核继续解析链接，最终到达哪个授权路径就受该路径约束。硬链接、副本、bind 别名及同一来源的其他 grant 路径按各自声明处理。Runtime 不枚举拒绝子树的文件，也不要求该文件系统不可变。必要的祖先目录可通过同路径私有挂载固定，任务对这些挂载点的重命名可能受限。文件级拒绝不受支持。准备时不存在的目标警告后跳过，运行期间出现的新目录不会触发重新安装。详见 [Policy v1](policy.md#目录拒绝规则)。

## macOS scratch 清理

macOS 在准备阶段固定新建 scratch 的父目录和根目录 FD，并记录 dev/ino/uid。进程组停止后，清理通过固定父 FD 遍历和 unlinkat，使用堆栈处理深层目录；仅对同设备、同 owner 的已核验目录恢复必要的 owner 权限，恢复时不跟随符号链接，重新打开后再次校验身份。普通文件及链接只删除目录项，不修改其内容或权限。根或子目录身份变化、跨设备/owner 边界及系统调用失败继续报告清理错误。

这只修复任务改变自有目录权限后的清理行为，不扩大 macOS 的进程组清理范围；另建 session 的后代、运行时异常死亡和恶意的外部同 UID 进程仍不在完整回收保证内。
