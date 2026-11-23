# 目录授权中的嵌套挂载：设计

> 状态：已落地。Exec 与 Zygote 按本文安装递归子树；第 1 节保留为落地前的问题记录。  
> 范围：Linux user/mount namespace 基础层（Exec 与 Zygote）。不改变 Landlock、seccomp、cgroup 或 macOS Seatbelt。  
> 参考：bubblewrap 0.8.0 的 `bind_mount()` 行为；本仓库已把 `open_tree` / `move_mount` / `mount_setattr` 列为必需前提（见 [enforcement.md](enforcement.md)）。

## 1. 问题

当前实现在准备阶段拒绝“目录 grant 内已有子挂载”的授权：

```text
namespace directory grant contains a nested mount: /usr
```

源挂载用非递归 `open_tree(OPEN_TREE_CLONE)`。在非特权 user namespace 里，对带子挂载的目录做非递归绑定会被内核拒绝，因此预检查拒绝只是把安装期失败提前成可读错误。

这与策略作者的直觉冲突：授权路径按**子树**理解，而不是“该路径对应的单个文件系统对象”。默认 profile 授权 `/usr` 后，任何在 `/usr` 下挂了子挂载的宿主（WSL2、GPU 容器、部分发行版布局）都会在用户代码执行前失败，即使授权本意只是只读访问系统库。

## 2. 目标与非目标

### 目标

1. **子树语义**：目录授权表示“安装时该路径下的整棵可见子树”，子挂载默认进入沙箱。
2. **行为对齐 bwrap**：目录绑定递归带入；属性只加不减；可写授权下，宿主上可写的子挂载进沙箱后仍可写。
3. **机制用新挂载 API**：不采用 bwrap 的 `mount(MS_BIND|MS_REC)` + 逐个 `MS_REMOUNT`；用已列为前提的 `open_tree` / `move_mount` / `mount_setattr`，并加上递归标志。
4. **伪文件系统黑名单扩展到每个子挂载**：现有 grant 根上的类型检查不够；子挂载若为 procfs/sysfs/cgroup 等，整条授权失败关闭。
5. **失败关闭**：子挂载枚举、类型检查或递归属性设置任一步失败，整条授权拒绝；不忽略 `EACCES`。
6. **视图在安装时定格**：保持 `MS_PRIVATE|MS_REC`，宿主之后新增的挂载不会进入沙箱。

### 非目标

- 不引入外部 `bwrap` 二进制，也不为缺少新挂载 API 的内核提供降级路径。
- 不改变“目录授权覆盖其内容、共享对象上的宿主修改对载荷可见、不是快照”的既有语义。
- 递归授权本身不定义目录拒绝；Policy v1 另在任务私有 mount namespace 安装遮蔽。详见 [目录拒绝规则](policy.md#目录拒绝规则)。
- 不把宽 `/`、`/proc`、`/sys` 授权变为合法；这些仍在路径层拒绝。
- 不保证透明复制宿主挂载传播关系或共享组。

## 3. 决策摘要

| 议题 | 决策 |
|---|---|
| 目录授权语义 | 子树：递归带入安装时已存在的子挂载 |
| 只读授权 | 整棵树递归设为只读（外加 NOSUID/NODEV，见下） |
| 可写授权 | **参照 bwrap，对子挂载不做额外区分**；宿主上可写的子挂载进沙箱后仍可写 |
| 属性方向 | 只收紧：在克隆后的树上设置 `RDONLY`（仅只读授权）/`NOSUID`/`NODEV`；不清除宿主已有的更严标志 |
| 伪文件系统 | 现有黑名单应用到 grant 根 **以及** 其下每个子挂载；命中则拒绝该 grant |
| 设备节点 | 普通目录树仍用 `NODEV`；精确 `/dev/null`、`/dev/tty` 设备挂载例外不变 |
| 传播 | 继续 `MS_PRIVATE`，不用 bwrap 的 `MS_SLAVE` |
| 失败策略 | 任一子挂载检查或属性设置失败 → 拒绝；不静默跳过 |
| 检查时机 | 准备阶段读宿主挂载表做类型筛查；安装阶段递归克隆并递归设属性 |
| 执行报告 | 记录是否递归、子挂载数量；拒绝时指出违规子挂载路径与文件系统类型 |

## 4. 语义

### 4.1 授权覆盖什么

对目录 grant `P`：

1. 准备时固定 `P` 的源 FD（与 Landlock 共用同一固定对象）。
2. 若 `P` 下存在挂载点 `M`（`M != P` 且 `M` 以 `P` 为前缀），则 `M` 属于该授权的子树。
3. 安装时把 `P` 及其子挂载一并放入新根；载荷在新根内看到的路径布局与授权子树一致（空骨架祖先除外）。

文件 grant 与精确设备 grant 无子树问题，行为不变。

### 4.2 只读与可写

- **只读 grant**：对克隆树递归设置 `MOUNT_ATTR_RDONLY | NOSUID | NODEV`。载荷不能通过该树的任何挂载点写入。
- **可写 grant**：对克隆树递归设置 `NOSUID | NODEV`，**不**设置 `RDONLY`。子挂载保持各自可写性：宿主上只读的子挂载仍只读，宿主上可写的子挂载仍可写。这与 bwrap `--bind`（非 `--ro-bind`）一致。

可写子树因此可能包含“可写父 + 只读子”或“可写父 + 可写子”。策略作者若不能接受可写子挂载，应收窄授权路径，或在宿主侧去掉该挂载；实现不会为可写 grant 单独拒绝嵌套挂载。

### 4.3 与 Landlock / deny 的关系

- namespace 与 Landlock 仍基于同一源 FD；Landlock 按路径规则附加限制，不替代本节的挂载边界。
- Policy v1 在任务私有 mount namespace 安装授权后遮蔽 `filesystem.deny` 命中的目录及其子树。其他授权路径各自匹配。缺失路径警告后跳过。

### 4.4 `/dev` 与危险视图

宽 `/dev` 授权在典型宿主上含子挂载（如 `/dev/pts`、`/dev/mqueue`）。这些类型在黑名单中，递归方案下仍会因**子挂载类型筛查**被拒绝，而不是依赖“凡有子挂载一律拒绝”。没有子挂载的普通设备目录若被允许，仍靠 `NODEV` 阻止打开设备节点；精确 `/dev/null`、`/dev/tty` 例外不变。

显式授权 `/`、`/proc`、`/sys` 及其子路径继续在路径校验阶段拒绝。

## 5. 机制（新挂载 API）

### 5.1 为何不照搬 bwrap 的实现

bwrap 0.8.0 `bind_mount()` 的流程是：

1. `mount(src, dest, MS_BIND|MS_REC)`
2. 解析 `/proc/self/mountinfo`，找到目标及其子挂载
3. 对顶层与每个子挂载分别 `MS_BIND|MS_REMOUNT`，加上 `NOSUID`/`NODEV`/`RDONLY`
4. 子挂载遇到 `EACCES` 时忽略

本项目不采用该机制，因为：

- 已要求 `open_tree` / `move_mount` / `mount_setattr`，没有兼容旧内核的包袱。
- 逐个 remount 非原子；`EACCES` 忽略与失败关闭冲突。
- bwrap 在 pivot 前使用 `MS_SLAVE`，之后传播进来的挂载不会带上只读等标志；本项目保持 `MS_PRIVATE`，避免该缺口。

### 5.2 安装步骤（相对现状的变更点）

在现有顺序上，仅改“克隆”与“设属性”两步：

1. `unshare(CLONE_NEWUSER|CLONE_NEWNS)`，写 id map，`mount(MS_PRIVATE|MS_REC)`（不变）。
2. 对每个 grant：在私有化之后按 `host_path` 重新打开，核对与 pinned FD 的 dev/ino（不变）。
3. **变更**：`open_tree(reopened, "", OPEN_TREE_CLONE | AT_EMPTY_PATH | O_CLOEXEC | AT_RECURSIVE)`  
   - 文件/设备 grant 不传 `AT_RECURSIVE`（或传了也无子树）。
4. `fsopen/fsconfig/fsmount` 建空根，创建骨架，`move_mount` 挂入（不变）。
5. **变更**：`mount_setattr(tree, "", AT_EMPTY_PATH | AT_RECURSIVE, &attr)`  
   - 只读 grant：`attr_set = RDONLY | NOSUID | NODEV`（设备例外不加 `NODEV`）。  
   - 可写 grant：`attr_set = NOSUID | NODEV`。  
   - `attr_clr = 0`（不放宽）。
6. `pivot_root(".", ".")`、detach、能力清理、关闭 O_PATH（不变）。

`AT_RECURSIVE` 取值与内核 UAPI 一致（`linux/fcntl.h` 中为 `0x8000`）。probe 路径使用真实文件/设备挂载；需另加带目录子挂载的探测或矩阵用例，证明递归标志在目标内核上可用（见第 10 节）。

### 5.3 Zygote

Python 模板的 `_install_namespace` 必须与 Exec 使用同一语义：递归克隆与递归属性。Rust 准备阶段完成类型筛查后，通过既有 sealed namespace plan 把“该挂载为目录且允许递归子树”的信息交给模板；模板不得自行放宽黑名单。两条路径任一条失败都不得执行用户代码。

## 6. 伪文件系统类型筛查

### 6.1 黑名单（与现实现一致，扩展到每个子挂载）

准备阶段对 grant 根做 `fstatfs`；对每个子挂载路径再打开（`O_PATH|O_NOFOLLOW|O_CLOEXEC`，目录加 `O_DIRECTORY`）并 `fstatfs`。下列 `f_type` 任一命中则拒绝该 grant，错误信息包含违规路径与类型名或十六进制 magic：

| magic | 含义 |
|---|---|
| `0x9fa0` | procfs |
| `0x62656572` | sysfs |
| `0x27e0eb` | cgroup |
| `0x63677270` | cgroup2 |
| `0x64626720` | debugfs |
| `0x74726163` | tracefs |
| `0x73636673` | securityfs |
| `0xf97cff8c` | selinuxfs |
| `0xde5e81e4` | efivarfs |
| `0xcafe4a11` | bpf |
| `0x1cd1` | devpts |
| `0x6e736673` | nsfs |
| `0x534f434b` | sockfs |
| `0x50495045` | pipefs |
| `0x09041934` | anon_inode |
| `0x19800202` | mqueue |

不因“用户可能访问不到”而跳过无法 `fstatfs` 的子挂载：打开或 `fstatfs` 失败视为筛查失败，拒绝该 grant。

### 6.2 子挂载枚举

继续以准备时的 `/proc/self/mountinfo` 为准（与当前嵌套检测同源）。对 grant 路径 `P`，收集所有 `mountpoint != P` 且以 `P/` 为前缀（或等价的路径前缀关系，需正确处理 mountinfo 八进制转义）的挂载点。不在安装后再信任一轮宿主表作为安全前提；安装依赖递归 `open_tree` 捕获准备与安装之间仍附着在该树上的子挂载，私有传播阻止之后新挂载进入。

### 6.3 拒绝文案

区分两类错误，便于测试与诊断：

- 类型不合规：`namespace grant contains unsupported pseudo-filesystem at {path}`（或保留现有 `pseudo-filesystem grant is unsupported` 并附子路径）。
- 递归 API / 属性失败：沿用 namespace stage 的 `{stage, errno}`，不伪装成策略拒绝。

删除（或不再作为默认路径）纯因“存在任意子挂载”而拒绝的错误：`namespace directory grant contains a nested mount`。

## 7. 执行报告与审计

在 enforcement / namespace 相关报告字段中增加（具体字段名实现时可微调，但语义固定）：

- `directory_grants_recursive: true`（本设计落地后恒为真，或按计划版本报告）。
- 每个目录 grant：`nested_mount_count`（准备阶段计数）。
- 若因类型筛查拒绝：记录违规 `path` 与 `f_type`。

成功路径不要求把每个子挂载路径都写入默认报告（避免噪声）；矩阵与隔离测试可通过专用探测读取。拒绝路径必须足以定位问题。

## 8. 文档与测试契约变更

落地时同步修订，避免实现与文档打架：

| 文档 | 变更要点 |
|---|---|
| [filesystem.md](filesystem.md) | 删除“目录 grant 内已存在子挂载时拒绝准备 / 源挂载非递归克隆”的表述；改为子树语义、类型筛查、可写子挂载保持可写 |
| [zygote-template.md](zygote-template.md) | 同步：子挂载不再在准备阶段一律拒绝；黑名单适用于子挂载；安装使用递归 API |
| [namespace-testing.md](namespace-testing.md) | 第 5 节“危险视图 / 嵌套授权 / 文件系统特性”：改为“伪文件系统子挂载拒绝；普通数据面子挂载递归带入；禁止通过递归获得**超出授权意图**的内核接口视图”；删除“凡有子挂载均应拒绝”的绝对表述 |
| [enforcement.md](enforcement.md) | 在基础层简述递归克隆与属性；强调失败关闭与 `MS_PRIVATE` |

测试调整方向：

1. **删除或改写**断言“`/usr` 因嵌套挂载被拒绝”的 `VERIFIED REFUSAL`（`default_profile`、`run_cli`、`serve_cli`、`pty_cli` 等）：在存在普通数据面嵌套挂载的宿主上，默认 profile 应能进入执行或进入后续真实边界断言。
2. **新增** fixture：在测试自有目录下挂只读/可写子挂载（仅测自有路径，不改宿主全局 sysctl），覆盖只读 grant 全树只读、可写 grant 下可写子挂载仍可写、黑名单类型子挂载拒绝。
3. **保留**显式 `/proc`、`/sys`、宽 `/dev`（含 devpts）拒绝。
4. WSL2 上重跑 pytest / 契约 / 隔离套件，确认原先被 `/usr` 嵌套挂载挡住的失败是否暴露下一层问题。

## 9. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 可写 grant 带入意外可写绑定（例如把别的宿主目录 bind 到工作区子路径） | 文档明确子树语义；调用方收窄路径；后续若产品要求可再加“可写 grant 禁止子挂载”的可选策略开关（**本设计不包含**） |
| 只读 grant 仍只读可见敏感数据面子挂载（如 WSL 的 `/usr/lib/wsl/drivers`） | 与“授权 `/usr` 即授权其子树”一致；需要排除时应使用更窄 readonly 列表 |
| `AT_RECURSIVE` 在部分内核/过滤环境失败 | 已是必需 API 族的一部分；probe/矩阵覆盖；失败则 `namespace_ok` 或安装失败，不静默降级为非递归 |
| 准备与安装之间宿主改挂载表 | 威胁主体是宿主特权进程，不在载荷模型内；pinned FD + 私有传播保持与现网一致 |
| Exec / Zygote 行为分叉 | 共用准备期筛查与同一属性标志；模板侧禁止私自放宽 |

## 10. 实现顺序建议

1. 抽出共用的“伪文件系统 magic 集合 + 子挂载枚举 + 筛查”逻辑，供 `prepare` 对根与子挂载调用。
2. 去掉“任意嵌套即拒绝”；改为筛查失败才拒绝。
3. `install`：目录 grant 增加 `AT_RECURSIVE` 克隆与 `AT_RECURSIVE` `mount_setattr`。
4. Zygote 模板对齐；必要时扩展 sealed plan 字段（保持 schema 兼容策略与现有 FD 布局约束）。
5. 更新报告字段与上述文档。
6. 改测试：去掉过时的 nested-mount refusal，补矩阵与 WSL/原生回归。

验收标准：

- 在 WSL2 上，默认 `python-code` / `agent-base` 不再因 `/usr` 下数据面嵌套挂载而在准备阶段失败。
- 自建可写子挂载 fixture：可写 grant 内对该子挂载的写入成功；只读 grant 内对任何子挂载的写入失败。
- 自建 devpts/proc 等黑名单子挂载 fixture：准备阶段拒绝，用户代码未执行。
- `namespace_ok` probe 与 Exec/Zygote 正反向矩阵在委派 cgroup 环境下通过；不引入对宿主全局 sysctl/LSM 的修改。
