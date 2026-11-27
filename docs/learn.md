# `hypershell learn`：权限观测与人工审阅草稿

```text
hypershell learn --output FILE [--timeout SECONDS] [--] CMD [ARG...]
```

## 运行前需要理解的边界

**学习命令在当前用户权限下非隔离执行。只对已经信任的命令使用。** CLI 在执行前向 stderr 输出 `LEARNING RUN IS UNCONFINED` 警告。学习过程不安装 Landlock、seccomp 或私有 cgroup；被观测命令仍可读取宿主秘密、联网或修改宿主文件。不要用它探测不可信生成代码，也不要将 root 学习当作普通用户的权限证明。

Ubuntu 的 `hypershell-apparmor` 配套包给系统 Runtime 授予 user namespace 权限。`learn` 在该 AppArmor 标签下会在启动宿主命令前返回 126。

stdin 为 `/dev/null`，不支持交互输入。stdout/stderr 分别捕获、完成后回放，合计上限为 1 MiB；原始 trace 上限为 16 MiB。路径上限为 4,096 字节，唯一观测项和未完成 syscall 状态均有数量上限。超时、SIGINT/SIGTERM 或异常会终止并回收自有 tracer/后代，包括脱离原进程组的后代；清理未确认成功时不发布草稿。回收优先用 pidfd 钉住身份再发信号。解释器没有 `os.pidfd_open` 时，改为再次确认 `/proc` 中仍是自己的直接子进程，然后用数字 PID 发信号；确认和发信号之间该 PID 可能被系统复用，这条回退弱于 pidfd。collector 强制死亡时，tracer 的父死亡 SIGKILL 与 strace 的 EXITKILL 会终止正在追踪的进程；这不等于 collector 能完成正常回收和临时文件清理。超时和输出预算只是 collector 的收尾约束，并不是被执行命令的安全隔离或内存/磁盘限额。

## 草稿实际包含什么

只解析所选 syscall 的成功返回：

| 观测 | 输出 | 限制 |
|---|---|---|
| `open` / `openat` / `openat2` / `creat` | 返回 FD 对应的绝对路径，按访问标志分为 readonly/writable 建议 | 不自动提升为父目录、工作区或 HOME 授权；失败尝试不变成授权 |
| `connect` / `bind` | 成功连接/绑定的地址族和端点注释 | 仅生成注释，不生成 `[network]` |

普通路径会排序、去重，同一路径有写观测时归入 writable。带字符或块设备注解且适用于内置配置的 `/dev` 节点列入 `devices_allow` 注释。其他 `/dev` 路径、宿主 PTY 和 `/dev` 外的设备路径只作为观测列出。返回 FD 路径可以反映符号链接解析后的目标，但观测与后续运行之间仍可能有路径替换和文件系统变化；它不是固定 FD 的策略授权证明。目录规则、设备、ioctl 和创建/删除所需权限仍需人工判断。

成功网络记录当前支持 `AF_INET`、`AF_INET6` 和 `AF_UNIX`。遇到未知、截断或不支持的 trace 格式会返回 125，不发布部分草稿；这不是兼容任意 strace 版本或地址族的解析器。

生成内容复制完整的 Policy v1 `python-code` 基线，并将 `metadata.name` 设为 `learned-draft`。文件末尾的观测建议采用以下注释格式。

```toml
# [filesystem]
# read_only = [
#   "/example/observed-file",
# ]
# read_write = [
# ]
# devices_allow = [
# ]
```

**所有观测到的增量权限均为注释。** 草稿可由调用方显式选为完整策略。未编辑的草稿沿用 `python-code` 基线的隔离与网络继承行为，执行时提供工作区绑定。

不保存原始 trace、完整命令 argv 或环境值到草稿；临时 trace 在收尾时删除。**这不保证草稿不含秘密**：路径名、Unix socket 名和端点本身可能敏感，命令输出也会回放到调用者终端或日志。分享前应审阅内容。

只覆盖执行过的所选 syscall。`stat`、`access`、`exec`、`mmap`、rename/unlink 等路径变更、继承 FD、失败尝试和未执行分支不构成完整权限画像。成功运行一次，既不能证明观测最小，也不能证明另一次业务路径一定可用。长期服务、真实会话、外部工具和错误处理分支需分别验证。

## 输出与失败语义

输出父目录必须已存在且可信。执行命令前以 `O_EXCL` / `O_NOFOLLOW` 独占创建并固定一个新的 `0600` 文件；拒绝现存文件和末级符号链接，不覆盖它们，拒绝时不执行命令。使用不可被工作负载改写的审阅目录；这不构成对恶意同 uid/root 的防护。

只有命令退出 0、trace 完整可解析、未触及预算且清理确认完成后才写入草稿。失败时尝试清理保留的空输出文件；不能把执行期间出现的空文件当作有效结果。若被学习命令修改输出目录权限等导致清理失败，会返回 125 并提示 `reservation may remain`，须人工检查残留。不是原子 rename 发布，也不提供掉电或 SIGKILL 后无残留保证。

| 退出码 | 含义 |
|---|---|
| 0 | 已写入未激活草稿，仍需人工审阅 |
| 命令非零退出码 | 保留命令失败状态，不写草稿 |
| 2 | CLI 参数错误 |
| 124 | 学习超时，不写草稿 |
| 125 | 依赖/跟踪/解析/预算/输出文件或清理等基础设施失败，不写草稿 |
| 126 / 127 | 命令不可执行 / 未找到，不写草稿 |
| 130 / 143 | SIGINT / SIGTERM 中断并收尾，不写草稿 |

## 安全的人工审阅流程

以下仅运行已知的、无业务副作用的示例。审阅目录不要位于被学习命令可写的 workspace 中；正式业务命令应使用无敏感数据、可丢弃的受控环境。

```bash
umask 077
review_dir="$HOME/.local/state/hypershell-review"
mkdir -p "$review_dir"
draft="$review_dir/learned.toml"  # 必须尚不存在；重跑时选择新文件名

hypershell learn --output "$draft" --timeout 10 -- \
  /usr/bin/python3 -I -S -c 'print("hello")'

# 检查基线与草稿；用可信编辑器人工调整。
hypershell profile show python-code
"$EDITOR" "$draft"

# 编辑后先检查逻辑策略，再在真实委托环境检查可执行资源。
work="$(mktemp -d)"
hypershell policy check "$draft" --json
hypershell policy explain "$draft" --workspace "$work" --json

# 两项检查通过后，显式选择该文件执行受限回归。
hypershell run --profile "$draft" --workspace "$work" -- /usr/bin/python3 -I -S -c 'print("hello")'
```

人工编辑时逐项核对精确路径和必要访问类型，将确认的普通授权合入 `read_only` 或 `read_write` 列表。个别设备的授权使用 `devices_allow`。 `policy check` 验证声明，`policy explain` 准备并释放资源，受限执行回归验证实际命令。路径绑定和网络策略见[策略](policy.md)。
