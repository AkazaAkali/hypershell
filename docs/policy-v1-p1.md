# Policy v1 P1 实施与验收

本轮在 openEuler 24.03 x86_64 WSL、内核 `6.18.54.1-microsoft-standard-WSL2` 上验收。成功与拒绝路径在真实 systemd 用户委托中验证。其他 Linux 发行版和架构留待后续运行测试。macOS 只记录[支持缺项](macos-support-gaps.md)。

| 任务 | 当前支持 | WSL 证据 |
|---|---|---|
| T14a `dedicated_user` | 有实际权限时，可信子进程清空补充组并切换到指定非 root UID/GID。由启动器写入本次子进程的 user namespace 映射并核验身份。相同 UID/GID 保留原有组。 | UID 0 切换至 65534:65534，载荷核验真实、有效和保存 ID、空补充组、NNP 和输出属主。UID 1000 的同身份模式成功，无授权跨用户请求在准备时拒绝。 |
| T14b 非空 capability | 按控制进程凭证、策略及 Job drop 计算本次目标。Linux 在任务 user namespace 中核验 P/E/I/A/B 五集合。无法落实完整集合时返回具体原因。 | 普通用户执行保留 `CAP_NET_BIND_SERVICE`，追加 Job `ALL` 后五集合清空。命令和 Python Worker 均核对 `CAP_CHOWN` 的保留与清空，并检查执行报告。 |
| T14d Python Worker | `Executor` 的 code、path 和 call 使用独立新进程，复用 Linux 启动与回收。用户代码、文件读取和模块导入都在任务边界内运行。 | SDK 回归覆盖环境、cwd、umask、身份、stdin、FD 清理、Job syscall deny、启动失败时无载荷、超时、输出预算和回收。使用有权限的控制进程验证了 Worker 的 UID/GID 切换和输出属主。 |
| T14e 嵌套 deny | 在任务私有 mount namespace 遮蔽已存在的目录及其子树，覆盖共享可写工作区下的常见嵌套目录。准备时缺失的路径警告后跳过。其他授权路径按各自声明处理。 | WSL UID 1000 委托会话验证了普通可写工作区、符号链接解析、同名开头的相邻目录、未声明的副本和硬链接、单独声明的 bind 别名、缺失警告、不支持文件目标以及启动前目录项替换时拒绝执行。 |

## 保留范围

- 文件级 `deny` 留待后续。路径级遮蔽不追踪宿主运行期间的目录变化。策略作者如需拒绝已获准的副本和其他路径入口，须分别排除其授权或声明目录拒绝。详见 [Policy v1](policy.md#目录拒绝规则)。
- `Executor` 当前每次用一个新进程。COW 模板、可复用 Worker 池和 `[execution]` 配置实际驱动运行模型归后续阶段。
- `strict`、`custom` 保留声明解析和执行拒绝。其他延期章节继续按 v1 完整校验。

## 验证入口

在 WSL 构建和暂存当前 Runtime 后，使用实际 UID 1000 的 `systemd-run --user` 委托执行 SDK、独立契约与隔离验收。用于交叉身份切换的 `credentials_v1` 测试还使用具备实际授权的 UID 0 委托会话。

- Rust 工作区通过 `cargo test --workspace --offline --locked` 验证。受内核和身份约束的集成用例在对应委托中单独执行。
- `process_v1` 使用测试自有的普通可写工作区验证目录级遮蔽。运行于真实委托并设置 `HYPERSHELL_REQUIRE_KERNEL_TESTS=1`，缺少受支持环境时明确失败。
- `deny_alias` 使用测试自有目录的 bind 别名。通过 `HYPERSHELL_DENY_BIND_FIXTURE` 提供可由测试用户写入的夹具根，包含 `workspace/nested/private/fixture.txt`（内容为 `test fixture`）及绑定到 `workspace/nested` 的 `alias`。设置 `HYPERSHELL_REQUIRE_DENY_BIND_TEST=1` 可强制验证。
- SDK 用例位于 `python/tests`，独立验收位于 `tests/contracts/test_exec.py` 与 `tests/isolation/run.py`。WSL 运行报告保留 `release_ready=false`，供后续原生发行验证补齐。

本轮 Rust 工作区测试 272 项通过，普通用户 `process_v1` 与 `deny_alias` 专项合计 9 项通过。Python SDK 全量测试 558 项通过、2 项原生 macOS 用例跳过。独立执行契约为 22 项通过、1 项原生 macOS 用例跳过。独立隔离与启动故障验收 11 项全部通过。
