# Contributing to mitmproxy-mcp

Thanks for your interest in contributing!

## Development Setup

`mitmproxy-mcp` uses [`uv`](https://docs.astral.sh/uv/) and targets Python 3.15+ (`.python-version` pins `3.15`; `uv` manages the interpreter automatically).

```bash
uv sync
```

## Running Tests & Checks

All tests run against temporary `HOME` and data directories and never touch your real `~/.mitmproxy` or `~/.local/state/mitmproxy-mcp`.

```bash
uv run pytest -q                               # unit tests (DeprecationWarning treated as error)
uv run pytest -q -m e2e                        # end-to-end stdio server + local HTTP/SSE/WS origins
uv run ruff check && uv run ruff format --check
uv run ty check && uv run ty check --python-platform win32
```

## Pull Request Guidelines

- Keep commits small, focused, and easy to review.
- Make sure unit tests, e2e tests, `ruff`, and `ty` all pass.
- Update `README.md` / `README.zh-CN.md` if your change alters user-facing behavior or options.
- **Never** commit unredacted `.mitm` capture files, `.log` files, or real credentials.

## Licensing

Contributions follow GitHub's standard "inbound = outbound" model: by submitting a pull request, you agree that your contribution will be licensed under the repository's [MIT License](LICENSE). No separate CLA or DCO sign-off is required.
