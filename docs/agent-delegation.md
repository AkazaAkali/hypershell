# 智能体运行时的委托链与沙箱边界

`hypershell run` 包住的是**进程**，不是**智能体**。当载荷本身是一个客户端/运行时分离的
智能体（hermes 即如此）时，"沙箱内进程"与"执行工具的进程"不是同一个。本文记录实测
证据、影响面与缓解路径。结论先行：

- 沙箱的文件系统隔离本身有效：载荷在沙箱内按路径写越界路径会被拒（EROFS）。
- 逃逸通道是**授权目录里的本机 IPC**：载荷连上 `~/.hermes/gateway.sock`，把会话与
  工具执行委托给常驻的非沙箱网关进程。网络隔离（netns）挡不住它——它不走 TCP。

## 现象

`run --profile hermes -- hermes` 启动的智能体可以把文件写到授权之外的路径（如
`/home/arron/xxx`），且交互式 TUI 完全可用。

## 证据链（2026-11-28 实测）

1. **排除载荷执行**：对整个启动树做 `strace -f -e trace=%file`（16 个 pid），目标文件
   的 `openat` 从未出现——写入方不在沙箱进程树里。
2. **唯一出站通道**：`strace -f -e trace=connect` 显示沙箱内 hermes CLI 的唯一成功
   出站连接是 `connect(/home/arron/.hermes/gateway.sock) = 0`（AF_UNIX）。
3. **写入指纹**：目标文件 stat 的 Birth→Modify 仅 9ms（16MB 单次突发写入完成），
   与智能体自述的"25 秒慢写"矛盾——执行方自行改写了命令，叙述不可作为证据。
4. **网关日志**：沙箱内发起的轮次出现在常驻网关的 `~/.hermes/logs/gateway.log`
   （`inbound message ... msg_len=22`，与探针文本长度一致）；`journalctl -t hermes`
   可见对应轮次的 WARNING 级工具日志。
5. **当事者自述**：常驻 hermes 自述"PID 3270968 自己执行 write_file"——该 PID 正是
   `gateway.sock` 的监听者。hermes 源码佐证：`cli_init_mixin.py`
   "The session's tools run in the gateway"；`tools/file_tools.py:918` 实现
   `write_file_tool`；CLI 的会话建在网关上（session.create / prompt.* RPC）。

注意 `> file` 形式的写不属此案：那是调用方 shell 在沙箱启动前打开的重定向
（载荷不存在时文件照样被创建），是 Unix 语义而非逃逸。

## 影响面

| 层 | 是否被沙箱约束 |
| --- | --- |
| 载荷进程自身的路径读写（open/write/patch） | 是，landlock 生效 |
| 智能体的工具执行（write_file/terminal/…） | 否——由常驻网关执行，完整用户权限 |
| 模型推理 | 本就在远端 API |
| 常驻网关自身 | 否（systemd 用户服务） |

`~/.hermes/gateway.sock` 因此是一条提权通道：任何能连上它的进程都能让网关以用户
完整权限执行工具。授予载荷 `~/.hermes` 可写，等于授予它这条通道。

## 缓解路径

1. **整装沙箱（hermes profile 模板已落地，两种模式均已验证）**：给沙箱内 hermes
   断掉对常驻网关的挂载，使其自起子进程网关（`ensure_gateway_runtime`，idle_exit
   模式）——该网关是载荷的子进程，被 landlock/seccomp 完整覆盖。配套
   `[syscalls] session_control = true`（网关 daemon 化需要 setsid，启动器已给
   载荷独立会话，解除拒绝是安全的）。

   **模式 A：共享 home，零自举（默认推荐）**。跑沙箱前停宿主网关
   （`systemctl --user stop hermes-gateway`），跑完重启。沙箱内 CLI 找不到
   socket 即自起网关，**直接复用系统已装的依赖环境**（私有 home 要 550MB
   自举只是因为它是空目录）。网关随沙箱 pid namespace 销毁而亡，无需手工
   清理。代价：窗口期内宿主网关及其会话/渠道下线；同一时刻只能一个沙箱
   实例。实测（2026-11-30，用户外部 shell 执行）：智能体对 `/home/arron`
   的 write_file 被拒 EROFS（staging 路径 `~/.hermes-tmp.*` 即被 landlock
   拦下），且智能体正确识别出唯一可写子树是授权的 `~/.hermes`——策略语义
   精确生效；宿主服务重启后 active 恢复。

   **模式 B：私有 home，无停机窗口**。`HERMES_HOME = "${AGENT_ROOT}/
   sandbox-home"`（模板里注释保留）。网关同样落沙箱内（实测 pid=12、
   pidns=4026533106），模型往返正常（无 [network] 段=继承启动器网络），
   write_file 被 EROFS 拒绝。首次自举约 550MB Python 依赖；慢链路建议在
   沙箱外以相同 HERMES_HOME（路径一致即可复用）预热一次，并经 pip.conf
   桥接镜像（hermes 自动转发 index-url 给 uv）；凭据（config.yaml/
   auth.json/.env）自行拷入私有 home，且必须剔除渠道 bot token（如
   WEIXIN_TOKEN——宿主网关独占，双持导致沙箱网关启动失败）；uv 锁钉死
   pypi.org，`UV_INDEX_URL`/`UV_DEFAULT_INDEX` 环境变量对 frozen 安装无效，
   镜像要走 pip.conf 文件。

2. **工具沙箱化（OpenClaw 模式）**：网关留在宿主作可信控制面，只把**工具执行**放进
   沙箱后端（OpenClaw 的 backend 契约：Docker/Podman/SSH/OpenShell/Crabbox）。
   hermes 目前无原生执行后端（`delegation_backends` 是模型路由），需 hermes 侧开发。
   这是把 hypershell/OpenSandbox 当作执行层的正路，属跨项目工作。
3. **hypershell 侧补强**：`filesystem.deny` 目前仅支持目录目标，无法屏蔽单个 socket
   文件；扩展为支持非目录目标可让"掐断 socket"成为通用手段。

## 复现

```
# 委托写入（成功=越界）：
./target/debug/hypershell run --profile hermes -- hermes -z '往 /home/arron/x.txt 写 ok'
# 载荷直写（被拒，隔离有效）：
./target/debug/hypershell run --profile hermes -- sh -c 'echo x > /home/arron/y.txt'
# 归因：
strace -f -qq -e trace=%file -o /tmp/t.log ./target/debug/hypershell run ... # 写入不在树内
strace -f -qq -e trace=connect -o /tmp/c.log ...                              # gateway.sock
journalctl -t hermes --since ...                                              # 网关日志（WARNING 级）
tail ~/.hermes/logs/gateway.log                                               # 全量
```
