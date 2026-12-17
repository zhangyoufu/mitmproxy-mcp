# mitmproxy-mcp

[English](README.md) | 简体中文

一个面向 AI agent 的 stdio [MCP](https://modelcontextprotocol.io/) server：**把 [mitmproxy](https://mitmproxy.org/) 直接跑在 server 进程里的一个专用线程上**，流量写入落盘文件，所有查询都以文件为准。

> **声明**：本项目为独立开源项目，**与 mitmproxy 官方项目无隶属或关联关系**。

- **文件为唯一事实来源**：mitmproxy 原生 flow 格式（`.mitm`）是唯一的数据来源，内存里只有轻量索引。代理录制（capture）和 `file_load` 加载的文件同属一个 **workspace**，同等对待。
- **稳定 flow ID**：先 `workspace_open(label)`，再 `proxy_start`。已落盘 flow 的 ID 为 `<fid>-<n>`（文件编号-文件内第几条记录），仅由文件决定，server 重启或崩溃后同一个 ID 仍然指向同一个 flow。
- **有预算、显式截断**：所有重操作都有时间/数据量预算，并明确标出截断（`truncated` / `reason` / `next_*`，文本首行给出可读提示）。
- **脚本化修改与拦截**：可变能力与审核拦截交给原生 mitmproxy Python 脚本，不另造 modify / replay 工具（重放用 `curl -x`）。
- **纯本地、未脱敏**：无任何遥测，数据全部留在本地；**录制与导出文件均为未脱敏的明文**（详见 [SECURITY.md](SECURITY.md)）。

## 安装与配置

需要 Python 3.15+（`.python-version` 固定小版本 `3.15`，补丁版本不限）。使用 [`uv`](https://docs.astral.sh/uv/) / `uvx` 运行时会自动下载并管理 Python 3.15。

> **注意**：`mitmproxy-mcp` 仅通过 **stdio** 提供 MCP 协议服务，**不接受任何 CLI 参数**。直接在终端里运行会阻塞等待 stdin 上的 JSON-RPC 消息，请将其配置到 MCP 客户端中使用。

### 快速使用（`uvx`）

**Claude Code：**

```bash
claude mcp add mitmproxy -- uvx --from git+https://github.com/zhangyoufu/mitmproxy-mcp mitmproxy-mcp
```

**通用 MCP JSON 配置**（Claude Desktop、Cursor、VS Code、Codex 等）：

```json
{
  "mcpServers": {
    "mitmproxy": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/zhangyoufu/mitmproxy-mcp", "mitmproxy-mcp"]
    }
  }
}
```

提示：可在仓库 URL 后附加 `@<ref>` 锁定指定 tag 或 commit（例如 `git+https://github.com/zhangyoufu/mitmproxy-mcp@<ref>`）。

### 环境变量

- `MITMPROXY_MCP_DATA_DIR`：覆盖数据目录。支持 macOS、Linux 和 Windows；POSIX 下默认为 `${XDG_STATE_HOME:-~/.local/state}/mitmproxy-mcp`，Windows 下在未设置 `MITMPROXY_MCP_DATA_DIR` 和 `XDG_STATE_HOME` 时默认为 `%LOCALAPPDATA%\mitmproxy-mcp`。
- `MITMPROXY_MCP_LOG_LEVEL`：server stderr 日志级别（默认 `WARNING`）。

### HTTPS 证书信任

拦截 HTTPS 流量需要让客户端信任 `~/.mitmproxy/mitmproxy-ca-cert.pem`（不存在时首次 `proxy_start` 会自动生成）。具体安装方式请参考 [mitmproxy 官方证书文档](https://docs.mitmproxy.org/stable/concepts/certificates/)。

## 架构

```text
server 进程
 ├─ 主线程：asyncio + mcp 2.x stdio server（tools.py / server.py）
 └─ proxy 线程：独立 event loop，运行 mitmproxy Master
      addon 链：default_addons()（ScriptLoader 之前插入 Streaming），链尾 Recorder
      Recorder ──写入──> 本次 proxy_start 的 capture 文件（先 tell() 再写，每条 flush）；所有 listener 写同一个文件
               ──回调──> FlowIndex（内存元信息，线程安全）
```

- flow **结束时**才写入文件；进行中的 flow 状态为 `live`，只在内存里（`proxy_stop` 时会写入，进程崩溃会丢失）。
- 读取 `live` flow 时通过 proxy 线程取当前状态；已写入的 flow 按 `offset` 随机读文件。
- `stdio_server()` 把 fd 1 重定向到 stderr，所以 mitmproxy 或用户脚本里的 `print` 不会破坏 MCP stdio 协议。
- 不开任何额外 TCP 端口，只有代理自己的监听端口（默认 `127.0.0.1:8080`）。

## 存储与 Workspace

```text
<data_dir>/                                      # POSIX：${XDG_STATE_HOME:-~/.local/state}/mitmproxy-mcp；Windows：%LOCALAPPDATA%\mitmproxy-mcp（MITMPROXY_MCP_DATA_DIR 可覆盖）
 └─ workspaces/<label>/                          # POSIX 下 0700，不自动清理
      ├─ workspace.json                          # 文件集合 {version, next_file_id, files}，仅在变化时原子重写
      ├─ workspace.lock                          # 文件锁，里面是持有者的 pid
      └─ captures/
           ├─ <fid>-<YYYYmmdd-HHMMSS>.mitm       # POSIX 下 0600，每次 proxy_start 新建文件，从不追加到旧文件
           └─ <fid>-<YYYYmmdd-HHMMSS>.log        # 代理日志，首行记录 proxy_start 参数（敏感选项已脱敏）
```

- **workspace**：`workspace_open(label)` 创建或打开并扫描其中每个文件（可取消，约 13,000 个 flow/秒，索引约 1.5 KB/flow）。支持 macOS、Linux 和 Windows；同一时刻一个 workspace 只能被一个 server 进程打开（POSIX 下用 `flock`，Windows 下用系统文件锁，第二个进程会得到带 pid 的错误）。`proxy_start`、`file_load`、`file_unload` 需要先打开 workspace；读类 tool 没有 workspace 时只看到空索引。代理运行中不能切换 workspace（先 `proxy_stop`）；重新打开当前 label 即重新扫描（也会纳入已加载文件的新增记录）。
- **文件编号 `fid`**：从 1 开始、从不复用。capture 在 json 中记相对路径，`file_load` 加进来的文件记绝对路径、大小和 mtime。打开时文件缺失或不可读会保留条目（编号继续占用，可用 `file_unload` 删除）；已加载文件变小或同大小但 mtime 变化时会发出警告（flow ID 可能已指向其他 flow）；仅变大则不警告，新记录接在后面。
- **flow ID**：已写入记录为 `<fid>-<n>`（从 1 起，按写入顺序）。仍在内存里的 live flow 为 `<fid>-live-<n>`；写入后得到 `<fid>-<n>`，live ID 在 server 退出前继续指向它，重启后失效。
- **mitmproxy confdir**：使用默认的 `~/.mitmproxy`，进程内仅用于读取/生成 CA 证书。**`~/.mitmproxy/config.yaml` 不会被应用**（嵌入的 `Master` 不读该文件）；配置一律通过 `proxy_start` 的 `options` 或 `options_set` 传入。
- **录制与导出**：`proxy_stop` 后 capture 留在 workspace 中（只读，不可 `file_unload`，除非磁盘文件缺失或不可读）。需将部分流量另存时使用 `flows_export`。`flows_export` / `flow_export` 拒绝写入数据目录（含所有 workspace）、`~/.mitmproxy` 及 workspace 内的任何文件（按真实路径与 inode 比较），这只是防误覆盖保护，**不是安全边界**（加载进代理的脚本可以写任意路径）。

## Tools

| Tool | 作用 |
|---|---|
| `workspace_open` | 创建/打开 workspace 并扫描其中文件；返回文件列表与 `warnings`（缺失、不可读或已改动的文件）。 |
| `proxy_start` / `proxy_stop` / `status` | 启停代理（listener 通过 mitmproxy `mode` 选项配置，运行中可用 `options_set` 增删）；查询状态（`stopped` / `starting` / `running` / `stopping` / `crashed` / `unresponsive`）、监听地址、capture 路径、拦截队列、`recent_errors`、`python_bin`、当前 `workspace` 及已有 `workspaces`。 |
| `file_load` / `file_unload` / `file_list` | 把已有 `.mitm` 文件以只读方式加入 workspace、移除已加载条目（不删除原文件）、列出 workspace 文件（`file` 编号、`kind`、flow/live 数、录制/缺失/不可读状态）。 |
| `flows_list` | 过滤并分页列出 flow（新到旧，不透明 `next_cursor`）。结果首行为 JSON（计数、游标、`seq`、`rows`），随后每条 flow 一行摘要（每页约 4 万字符上限，URL 与错误截断至 200 字符）。 |
| `flows_wait` | 长轮询新增/变化的 flow（含 `intercepted`）；`after_seq=0`（默认）先返回当前匹配项，返回 `seq` 供下次传入。 |
| `flows_grep` | 在按 Content-Encoding 解码后的 body、header、URL、消息及 DNS 文本中搜索（新到旧），采用线性时间 RE2 正则并受时间/扫描量预算限制，用 `cursor` 续扫。 |
| `flow_get` / `flow_messages` / `flow_read` / `flow_export` | 查看结构化详情（含文件 `path`/`offset`）、按时间分页查看 WS/TCP/UDP 消息、分页读取任意 part、或将完整 part 流式导出到文件（默认 `decode=true` 解码；`decode=false` 保留原始传输字节）。 |
| `flows_export` | 将匹配的整条 flow 按原始记录导出为 `.mitm` 文件；需要 HAR 时用 `mitmdump -nr <file> --set hardump=<out.har>` 转换。 |
| `flows_resume` / `flows_kill` | 放行或终止被拦截的 flow，`flows_kill` 的 `reason` 会写入 flow comment。 |
| `options_help` / `options_get` / `options_set` | 查询选项说明（无需启动代理）、读取当前值、运行时修改选项（含 `mode`、`scripts`、`intercept_timeout`、`response_streaming`、`stream_content_types` 等）。 |

## 拦截（用脚本）

通过 `proxy_start(options={"scripts": [...]})` 或 `options_set({"scripts": [...]})` 加载脚本，修改文件后约 1 秒热加载。由脚本决定拦截哪些流量：

```python
def request(flow):
    try:
        if not audited_ok(flow):
            flow.intercept()  # 等待 flows_resume / flows_kill，或超时自动 kill
    except Exception:
        flow.kill()  # fail-closed：mitmproxy 遇到脚本未捕获异常默认放行
```

- 被拦截的 flow 状态为 `intercepted`；队列非空时**每个 tool 的结果**第一行都是 `[attention: N flows intercepted, oldest Xs, auto-kill in Ys — ...]`。
- `intercept_timeout`（默认 120 秒，0 = 永不超时）到期后 flow 会被自动 kill 并写入 comment（fail-closed）。
- **流式传输注意**：请求 body 超过 `stream_large_bodies` 时在 `request` hook 之前就已发往上游（严格审计时设为 `null`，或在 `requestheaders` 拦截）；流式响应在 `response` 阶段拦截时数据已发给客户端，脚本对其修改只写入文件、不会发给客户端；其余脚本修改以修改后的内容写入文件。

## 已知局限与设计取舍

- **进程内运行（弱隔离）**：mitmproxy 与用户脚本都在 MCP server 进程内运行（以此换取零 IPC 开销且不开额外端口）。`os._exit` 或 native 崩溃会带走整个 server；死循环会卡住代理线程（启动较慢时 `status` 可能显示 `starting`，代理线程卡死时显示 `unresponsive`，关闭超时时显示 `stopping`，需重启 server 恢复）。已写入的记录是完整的（每条 flush，不做 fsync）。
- **无自动存储清理**：workspace、录制文件和日志不会自动过期或清理，请按需手动删除（如 POSIX 下 `rm -rf ~/.local/state/mitmproxy-mcp`，Windows 下删除 `%LOCALAPPDATA%\mitmproxy-mcp`）。
- **无内存硬上限**：内存索引约 1.5 KB/flow；流式 body 仍会被 mitmproxy 完整保存在内存中直到 flow 结束写入文件，峰值约为 body 大小的 3.5 倍且位于 server 进程内（累计写入超过 64 MB 后会主动触发循环 GC 回收 mitmproxy layer 引用环）。下载大文件可能触发 OOM，请用 `ignore_hosts` / `allow_hosts` 排除。
- **仅返回文本结果（不含 `structuredContent`）**：实测 Claude Code 在同时存在文本与 `structuredContent` 时只把后者交给模型，会丢掉首行提示与 flow 摘要行，因此结果格式统一为文本（`[attention]`/提示行、一行 JSON、flow 摘要行）。未来可能会考虑提供独立的 HTTP/JSON API，欢迎提交 PR。
- **无遥测、未脱敏明文**：所有数据仅保存在本地，所有录制文件与导出文件均为**未脱敏明文**（POSIX 下权限 `0600`；Windows 下 workspace 录制与日志依赖 `%LOCALAPPDATA%` 仅当前用户可读的目录 ACL，导出文件继承目标目录的 ACL）。完整威胁模型与凭证处理说明请见 [SECURITY.md](SECURITY.md)。
- **live 与流式 body 可见性**：live flow 在结束前仅存在于内存；进程崩溃时 capture 末尾可能有半条记录（扫描时自动忽略）。默认 `response_streaming="types"` 下，流式响应（SSE、NDJSON、gRPC 及超过 `stream_large_bodies` 的 body）在结束前 `resp_bytes` 为 0，`flow_read` / `flows_grep` 无法读取内容；WebSocket / TCP 消息支持实时读取。
- **`CONNECT` 隧道**：成功的 `CONNECT` 隧道本身不单独记录（与 mitmproxy 的 `Save` 行为一致），隧道内的请求会记录；被拒绝、上游不可达或被 kill 的 `CONNECT` 会作为 error flow 记录，脚本也可以在 `http_connect` 中调用 `flow.intercept()`。
- **依赖 mitmproxy 内部接口**：依赖 proxyserver 的 connections/transports/servers 及 addon 顺序，`pyproject.toml` 精确固定 `mitmproxy==12.3.1`（使 `uvx` 安装的版本与测试版本一致）。
- **脚本报错行为**：脚本未捕获异常时 mitmproxy 默认放行（请按上方模板 fail-closed）。`proxy_start` 时脚本加载失败会直接阻止启动（fail-closed）；运行中热加载或 `options_set` 加载失败时，mitmproxy 会在无该脚本的情况下继续代理（fail-open）。每次修改后请检查 `options_set` 返回的 `errors` 与 `status.recent_errors`；严格管控出网时，先将新版本写入新文件并确认可正常加载后再切换。

## 开发

```bash
uv sync
uv run pytest -q               # 单元测试（DeprecationWarning 视为错误）
uv run pytest -q -m e2e        # 真实 stdio server + 本地 HTTP/SSE/WS 源站
uv run ruff check && uv run ruff format --check
uv run ty check && uv run ty check --python-platform win32
```

所有测试均使用临时 `HOME` 和数据目录，不会触碰真实的 `~/.mitmproxy`。贡献指南请参见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 安全与许可证

- 威胁模型、负责任使用说明与漏洞报告渠道请见 [SECURITY.md](SECURITY.md)。
- 本项目基于 [MIT License](LICENSE) 开源。
