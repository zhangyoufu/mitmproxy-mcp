# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via **GitHub Security Advisories**:

- https://github.com/zhangyoufu/mitmproxy-mcp/security/advisories/new

Please do **not** open public GitHub issues for suspected security vulnerabilities, and **never** attach unredacted `.mitm` capture files, `.log` files, or real credentials to any report.

## Threat Model & Known Design Behaviors

`mitmproxy-mcp` is a local developer and debugging tool that embeds mitmproxy inside an MCP server process. By design, it does **not** attempt to sandbox an untrusted AI agent or restrict what mitmproxy can do:

- **No sandbox over agent/mitmproxy capabilities**: Any MCP client allowed to call `proxy_start`, `options_set`, `file_load`, `flow_export`, or `flows_export` effectively has the privileges of the server process:
  - Loading mitmproxy Python scripts executes arbitrary Python code **in-process**.
  - `file_load` reads `.mitm` files from arbitrary paths accessible to the server user.
  - `flow_export` and `flows_export` write files to user-specified absolute paths.
- **`is_protected_path` is an accident guard, not a security boundary**: Export tools refuse paths under the server data directory, `~/.mitmproxy`, and active workspace files to prevent accidentally corrupting active captures, flow offsets, or CA files. Scripts loaded into the proxy can still access any path permitted by the OS.
- **Recordings and exports are unredacted plaintext**: Captured `.mitm` files and exported payloads/flows are written with mode `0600` (owner-readable only) on POSIX; on Windows, workspace captures and logs rely on owner-private user-directory ACLs under `%LOCALAPPDATA%` while exported files inherit the target directory's ACL. All of them contain **unredacted** traffic, including cookies, `Authorization` headers, API keys, tokens, and bodies, and are never automatically deleted.
- **Credential-bearing options in `options_get` / `options_set`**: By design, `options_get` and `options_set` may return credential-bearing mitmproxy options (`proxyauth`, `upstream_auth`, `cert_passphrase`) in plaintext. Only the initial `proxy_start` options line written to the `.log` file redacts those fields.

## Operational Guidance

- **Protect `~/.mitmproxy/`**: Keep the mitmproxy CA private key (`~/.mitmproxy/mitmproxy-ca.pem`) strictly private. Anyone with the CA private key can forge TLS certificates for any host trusted by clients that installed that CA.
- **Treat captured traffic as untrusted data**: Traffic inspected by an AI agent can contain malicious instructions aimed at hijacking agent tool calls (prompt injection). Review intercepted flows carefully before calling `flows_resume`, and avoid running unreviewed scripts or commands derived from captured payloads.
- **Be careful with `listen_host` / `mode`**: Listeners default to `127.0.0.1:8080`. Binding to `0.0.0.0` or another non-loopback address exposes the proxy (and any traffic routed through it) to your network; configure authentication (`proxyauth`) and firewall rules if non-local access is ever required.
- **Clean up captures when done**: Remove workspace data when no longer needed (e.g., `rm -rf ~/.local/state/mitmproxy-mcp` on POSIX, or delete `%LOCALAPPDATA%\mitmproxy-mcp` on Windows).

## Responsible Use

Only use `mitmproxy-mcp` to intercept, record, or inspect network traffic that you own or have explicit authorization to test.
