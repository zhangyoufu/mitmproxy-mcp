# AGENTS.md

Guidance for coding agents working in this repository.

## Architecture & Deliberate Non-Goals

Do not "fix" or add abstractions around intentional design decisions:

- **In-process mitmproxy**: `mitmproxy` runs on a dedicated thread inside the stdio MCP server process (`src/mitmproxy_mcp/runtime.py`). Native `.mitm` flow files are the single source of truth; memory holds only lightweight metadata (`FlowIndex`).
- **No security sandbox over agent/mitmproxy capabilities**: Do not add policy switches to restrict scripts, `file_load`, `flow_export`/`flows_export`, `listen_host`, or redact `options_get` credentials. `is_protected_path` is strictly an accident guard against corrupting active workspace/CA files.
- **No automatic storage cleanup & no hard memory cap**: Workspaces/captures stay on disk until manually removed; streamed bodies are recorded in memory by mitmproxy before flush.
- **Text-only MCP tool results**: Do not add `structuredContent` to tool results (clients like Claude Code drop text lines when both exist).
- **Stdio-only entry point**: `mitmproxy-mcp` speaks MCP over stdin/stdout with no CLI flags.
- **Python 3.15+ & pinned `mitmproxy`**: Keep `requires-python = ">=3.15"` and an exact `mitmproxy==12.3.1` pin (`brotli>=1.2.1`) so `uvx` installs match the tested release (Dependabot proposes updates via PRs); do not add compatibility shims for older Python or older `mitmproxy` releases.
- **Not published to PyPI**: Distributed via `uvx --from git+https://github.com/zhangyoufu/mitmproxy-mcp mitmproxy-mcp`.

## Bilingual Documentation Alignment

- `README.md` (English, primary) and `README.zh-CN.md` (Simplified Chinese) **must stay strictly aligned** in sections, behavior, defaults, tool descriptions, environment variables, and known limitations.
- Any change that alters user-facing behavior, tools, options, storage layout, or limitations must update **both** `README.md` and `README.zh-CN.md` in the same change (and `SECURITY.md` when relevant).
- Keep MCP client config examples compact; link HTTPS CA setup to the official mitmproxy certificates documentation rather than duplicating per-OS tutorials.

## Implementation & Testing Conventions

- **Single source of truth**: Derive shared values from one definition (e.g., package version via `importlib.metadata`, wire JSON escaping/sizing via `parts.json_dumps`/`parts.json_size`, timeouts from `runtime.CALL_TIMEOUT` and `recorder.DEFAULT_INTERCEPT_TIMEOUT`).
- **Prefer stdlib and explicit flags**: Use Python 3.15 stdlib (e.g., `compression.zstd`, `ntpath.isreserved`) over adding third-party dependencies; avoid substring heuristics where an explicit boolean/type can be passed.
- **Cross-platform (macOS, Linux, Windows)**:
  - Keep binary `os.open()` flags paired with `getattr(os, "O_BINARY", 0)` and preserve cross-platform workspace locking (`fcntl` on POSIX, `msvcrt` on Windows).
  - Never hardcode POSIX-only paths (like `/nonexistent` or `/dev/fd`) in tests; guard POSIX-only `st_mode` checks, symlinks, and `SIGTERM` tests for `sys.platform == "win32"`.
- **Context budget guards**: Keep every tool description `< 4096` chars and total serialized `tools/list` `< 40_000` chars (enforced by `tests/test_server.py`).
- **No test-to-test private imports**: Shared test helpers belong in `tests/helpers.py` or `tests/a_helpers.py`.
- **Never commit unredacted captures or mirror URLs**: Keep `uv.lock` pinned to official `https://pypi.org/simple`.

## Required Checks Before Committing

```bash
uv run ruff check && uv run ruff format --check
uv run ty check && uv run ty check --python-platform win32
uv run pytest -q
uv run pytest -q -m e2e
uv lock --check
```
