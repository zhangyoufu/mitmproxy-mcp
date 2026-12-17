# mitmproxy-mcp

English | [简体中文](README.zh-CN.md)

A stdio [MCP](https://modelcontextprotocol.io/) server for AI agents that **embeds [mitmproxy](https://mitmproxy.org/) directly on a dedicated thread inside the server process**, writing captured traffic to disk and using the flow file as the source of truth.

> **Disclaimer:** This is an independent community project and is **unaffiliated with the official mitmproxy project**.

- **File-first design**: Native mitmproxy flow files (`.mitm`) are the single source of truth; memory holds only a lightweight index. Proxy captures and files added via `file_load` live together in a **workspace** and are queried identically.
- **Stable flow IDs**: Open a workspace with `workspace_open(label)`, then run `proxy_start`. Written flow IDs have the form `<fid>-<n>` (file ID + 1-based record index), derived solely from the file so IDs stay valid across restarts and crashes.
- **Bounded & explicit**: Heavy operations enforce time/size budgets and explicitly mark truncation (`truncated`, `reason`, `next_*`, plus a human-readable first line).
- **Scriptable interception**: Traffic modification and hold-for-review interception use native mitmproxy Python scripts rather than bespoke modify/replay tools (replay requests with `curl -x`).
- **Local & unredacted**: No telemetry — all data stays on your machine. **Recordings and exports are unredacted plaintext** (see [SECURITY.md](SECURITY.md)).

## Installation & Configuration

`mitmproxy-mcp` requires Python 3.15+ (`.python-version` pins `3.15`, any patch release). When invoked via [`uv`](https://docs.astral.sh/uv/) / `uvx`, Python 3.15 is downloaded and managed automatically.

> **Note:** `mitmproxy-mcp` speaks MCP over **stdio** only and does **not** accept CLI flags. Running it directly in a terminal will wait for JSON-RPC messages on stdin; configure it in your MCP client instead.

### Quick start (`uvx`)

**Claude Code:**

```bash
claude mcp add mitmproxy -- uvx --from git+https://github.com/zhangyoufu/mitmproxy-mcp mitmproxy-mcp
```

**Generic MCP JSON** (Claude Desktop, Cursor, VS Code, Codex, etc.):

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

Tip: Pin a specific tag or commit by appending `@<ref>` to the repository URL (e.g., `git+https://github.com/zhangyoufu/mitmproxy-mcp@<ref>`).

### Environment variables

- `MITMPROXY_MCP_DATA_DIR`: Override the server data directory. Supported on macOS, Linux, and Windows; defaults to `${XDG_STATE_HOME:-~/.local/state}/mitmproxy-mcp` on POSIX, or `%LOCALAPPDATA%\mitmproxy-mcp` on Windows when `MITMPROXY_MCP_DATA_DIR` and `XDG_STATE_HOME` are unset.
- `MITMPROXY_MCP_LOG_LEVEL`: Server stderr log level (default: `WARNING`).

### HTTPS interception (CA trust)

To inspect HTTPS traffic, configure your client to trust `~/.mitmproxy/mitmproxy-ca-cert.pem` (generated automatically on the first `proxy_start` if absent). See the [official mitmproxy certificates documentation](https://docs.mitmproxy.org/stable/concepts/certificates/) for installation instructions.

## Architecture

```text
server process
 ├─ main thread:  asyncio + mcp 2.x stdio server (tools.py / server.py)
 └─ proxy thread: dedicated event loop running mitmproxy Master
      addon chain: default_addons() (Streaming inserted before ScriptLoader), Recorder at tail
      Recorder ──writes──> capture file for this proxy_start (tell() then write, flushed per flow; all listeners share one file)
               ──notifies──> FlowIndex (in-memory metadata, thread-safe)
```

- Flows are written to disk **when they finish**. In-progress flows have state `live` and exist only in memory (flushed to disk on `proxy_stop`; lost on process crash).
- Reading a `live` flow queries the proxy thread; written flows are read by random-access `offset` from the file.
- `stdio_server()` redirects fd 1 to stderr so `print()` calls in mitmproxy or user scripts cannot corrupt the MCP stdio protocol.
- No extra TCP ports are opened beyond the proxy's own listeners (default `127.0.0.1:8080`).

## Storage & Workspaces

```text
<data_dir>/                                      # POSIX: ${XDG_STATE_HOME:-~/.local/state}/mitmproxy-mcp; Windows: %LOCALAPPDATA%\mitmproxy-mcp (override via MITMPROXY_MCP_DATA_DIR)
 └─ workspaces/<label>/                          # mode 0700 on POSIX, no automatic cleanup
      ├─ workspace.json                          # file set {version, next_file_id, files}, atomically rewritten on change
      ├─ workspace.lock                          # file lock holding the owner PID
      └─ captures/
           ├─ <fid>-<YYYYmmdd-HHMMSS>.mitm       # mode 0600 on POSIX, new file per proxy_start (never appended to old files)
           └─ <fid>-<YYYYmmdd-HHMMSS>.log        # proxy log (first line records proxy_start options, secrets redacted)
```

- **Workspaces**: `workspace_open(label)` creates or opens a workspace and scans its files (cancellable; ~13,000 flows/sec, ~1.5 KB/flow in index). Supported on macOS, Linux, and Windows; each workspace is locked (`flock` on POSIX, OS file lock on Windows) to one server process at a time. `proxy_start`, `file_load`, and `file_unload` require an open workspace; read tools see an empty index without one. Stop the proxy before switching workspaces; re-opening the current label rescans its files (picking up records appended to loaded files).
- **File IDs (`fid`)**: 1-based and never reused. Captures store relative paths; `file_load` files store absolute paths plus size and mtime. Missing or unreadable files keep their ID reserved (removable with `file_unload`). If a loaded file shrinks or changes mtime at the same size, `workspace_open` emits a warning that flow IDs may now refer to different flows; appended growth is accepted without warning.
- **Flow IDs**: Written records use `<fid>-<n>` (1-based write order). Live flows use `<fid>-live-<n>`; once written they gain `<fid>-<n>` while the live ID remains an alias until the server exits. Live IDs do not persist across restarts.
- **mitmproxy confdir**: Uses `~/.mitmproxy` solely for CA certificates. **`~/.mitmproxy/config.yaml` is not read** by the embedded `Master`; pass options via `proxy_start(options=...)` or `options_set`.
- **Captures & exports**: Captures remain read-only in the workspace after `proxy_stop` and cannot be unloaded (unless missing or unreadable on disk). Use `flows_export` to save selected flows elsewhere. Exports refuse paths inside the data directory, `~/.mitmproxy`, and workspace files (resolved by real path and inode) as an accident guard — **not** a security boundary (scripts loaded into the proxy can write anywhere).

## Tools

| Tool | Purpose |
|---|---|
| `workspace_open` | Create/open a workspace and scan its files; returns the file list and any `warnings` (missing, unreadable, or modified files). |
| `proxy_start` / `proxy_stop` / `status` | Start/stop the embedded proxy (listeners configured via mitmproxy `mode`, adjustable live via `options_set`); inspect state (`stopped`/`starting`/`running`/`stopping`/`crashed`/`unresponsive`), listen addresses, capture path, intercepted queue, `recent_errors`, `python_bin`, active `workspace`, and existing `workspaces`. |
| `file_load` / `file_unload` / `file_list` | Add an existing `.mitm` file to the workspace (read-only), remove a loaded file entry (without touching the file), or list workspace files (`file` ID, `kind`, flow/live counts, recording/missing/unreadable status). |
| `flows_list` | Filter and paginate flows (newest first; opaque `next_cursor`). Returns a JSON header line (`total_matching`, `truncated`, `next_cursor`, `seq`, `rows`) followed by one summary line per flow (~40k char page cap, URLs/errors cut at 200 chars). |
| `flows_wait` | Long-poll for new or changed flows (including `intercepted`). `after_seq=0` (default) returns current matches first, then returns `seq` for subsequent calls. |
| `flows_grep` | Search decoded bodies, headers, URLs, messages, and DNS text (newest first) with linear-time RE2 regex under time and byte budgets; continue via `cursor`. |
| `flow_get` / `flow_messages` / `flow_read` / `flow_export` | Inspect structured flow metadata (with file `path`/`offset`), paginate WebSocket/TCP/UDP messages, read paginated chunks of any part, or stream-export a full part to disk (`decode=true` by default; `decode=false` for raw wire bytes). |
| `flows_export` | Export matching flows as a raw `.mitm` file (byte-for-byte copy). Convert to HAR with `mitmdump -nr <file> --set hardump=<out.har>`. |
| `flows_resume` / `flows_kill` | Release or kill intercepted flows (`flows_kill` records `reason` in the flow comment). |
| `options_help` / `options_get` / `options_set` | Document options (without needing a running proxy), read current values, or update live options (`mode`, `scripts`, `intercept_timeout`, `response_streaming`, `stream_content_types`, etc.). |

## Interception with Scripts

Load mitmproxy addon scripts via `proxy_start(options={"scripts": [...]})` or `options_set({"scripts": [...]})` (file edits hot-reload within ~1 second). Scripts decide which flows to hold:

```python
def request(flow):
    try:
        if not audited_ok(flow):
            flow.intercept()  # waits for flows_resume / flows_kill, or auto-kills on timeout
    except Exception:
        flow.kill()  # fail-closed: mitmproxy lets traffic pass on unhandled script errors
```

- Held flows have state `intercepted`. While any flow is held, **every tool response** begins with `[attention: N flows intercepted, oldest Xs, auto-kill in Ys — ...]`.
- `intercept_timeout` (default `120` seconds, `0` = never) auto-kills held flows with a comment (fail-closed).
- **Streaming caveats**: Request bodies larger than `stream_large_bodies` are forwarded upstream before the `request` hook (set `stream_large_bodies` to `null` for strict outbound auditing, or intercept in `requestheaders`). Streamed responses held at the `response` stage have already been sent to the client — edits made in `response` are recorded to disk only; non-streamed script edits are recorded as modified.

## Known Limitations & Trade-Offs

- **In-process isolation**: mitmproxy and user scripts run inside the MCP server process. Accepting this trade-off avoids IPC overhead and extra ports, but `os._exit` or native crashes terminate the server, and busy loops freeze the proxy thread (`status` may report `starting` while a slow startup is in progress, `unresponsive` if the proxy thread stalls, or `stopping` if a blocked script delays shutdown; restart the server to recover). Already-written flow records remain intact (flushed per flow, without `fsync`).
- **No automatic storage cleanup**: Workspaces, captures, and logs accumulate on disk with no retention policy. Clean up manually when done (e.g. `rm -rf ~/.local/state/mitmproxy-mcp` on POSIX, or delete `%LOCALAPPDATA%\mitmproxy-mcp` on Windows).
- **No hard memory cap**: The in-memory index uses ~1.5 KB per flow. Streamed bodies are still recorded completely by mitmproxy in memory until the flow finishes, peaking at ~3.5x body size inside the server process (cyclic GC is triggered after every 64 MB of written bodies to clear mitmproxy layer reference cycles). Multi-gigabyte transfers can OOM the server; exclude bulk downloads with `ignore_hosts` / `allow_hosts`.
- **Text-only MCP results (no `structuredContent`)**: Tool results are returned as text only (`[attention]`/hint line if any, one JSON line, and flow rows if any). In testing, Claude Code drops text lines from model context when `structuredContent` is also present. A separate HTTP/JSON API may be considered in the future — PRs are welcome.
- **No telemetry; unredacted plaintext**: All data stays local, and all captured `.mitm` files and exports are **unredacted plaintext** (mode `0600` on POSIX; on Windows, workspace captures/logs rely on owner-private `%LOCALAPPDATA%` ACLs while exported files inherit the target directory's ACL). See [SECURITY.md](SECURITY.md) for the full threat model and credential-handling notes.
- **Live & streamed body visibility**: Live flows exist only in memory until completion; crashes may leave a trailing partial record (ignored on scan). With default `response_streaming="types"`, streamed responses (SSE, NDJSON, gRPC, or bodies above `stream_large_bodies`) have `resp_bytes=0` until the stream ends (`flow_read` / `flows_grep` cannot see them mid-stream), whereas WebSocket/TCP messages are readable live.
- **`CONNECT` tunnels**: Successful `CONNECT` tunnels are not recorded as standalone flows (inner requests are), matching mitmproxy's `Save` behavior. Rejected, unreachable, or killed `CONNECT` tunnels are recorded as error flows, and scripts can call `flow.intercept()` in `http_connect`.
- **mitmproxy internals**: Depends on mitmproxy internal APIs (proxyserver connections/transports/servers, addon ordering). `pyproject.toml` pins `mitmproxy==12.3.1` so `uvx` installs match the tested release.
- **Script error semantics**: Uncaught exceptions in scripts fail open in mitmproxy (use the fail-closed template above). Script load errors during `proxy_start` fail closed (proxy does not start), whereas hot-reload or `options_set` load errors fail open (proxy continues without the broken script). Always inspect `options_set` `errors` / `status.recent_errors`; for strict enforcement, write updates to a new file and switch via `options_set` only after verifying it loads cleanly.

## Development

```bash
uv sync
uv run pytest -q               # unit tests (DeprecationWarning treated as error)
uv run pytest -q -m e2e        # real stdio server + local HTTP/SSE/WS origins
uv run ruff check && uv run ruff format --check
uv run ty check && uv run ty check --python-platform win32
```

All tests use temporary `HOME` and data directories and never touch `~/.mitmproxy`. See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## Security & License

- Please review [SECURITY.md](SECURITY.md) for our threat model, responsible-use guidance, and vulnerability reporting process.
- Released under the [MIT License](LICENSE).
