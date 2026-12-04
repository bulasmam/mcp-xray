# @posewalker/mcp-xray — Live MCP Firewall, Secret Redactor & Token Profiler

[![npm version](https://img.shields.io/npm/v/@posewalker/mcp-xray.svg?color=9af8ac)](https://www.npmjs.com/package/@posewalker/mcp-xray)
[![License: MIT](https://img.shields.io/badge/License-MIT-9af8ac.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20Runtime-63c27b.svg)](#security--firewall-rules-built-in)

> **See what your MCP servers are actually executing, leaking, and costing in context tokens — before it reaches Claude Code, Cursor, Codex CLI, or Hermes.**

`mcp-xray` sits transparently between your coding agent and any stdio, Streamable HTTP, or legacy HTTP+SSE MCP server (`npx`, `uvx`, Python, Go, Node, or remote HTTP endpoints). Every `tools/list` and `tools/call` payload passes through an in-memory JSON-RPC 2.0 firewall with **zero runtime dependencies**.

```text
[Claude Code / Cursor / Codex]  <-stdio/HTTP->  [mcp-xray firewall]  <-stdio/HTTP/SSE->  [Any MCP Server]
                                                   │
                                                   ├─ Measures tools/list schema token tax
                                                   ├─ Scrubs leaked API keys / DB URIs ([REDACTED])
                                                   ├─ Blocks rm -rf, DROP TABLE, ~/.ssh reads (-32001)
                                                   └─ Optional JSONL audit log (--log trace.jsonl)
```

## Instant 5-Second Demo (Zero Install via `npx`)

```bash
npx -y @posewalker/mcp-xray demo
```

Or install globally:

```bash
npm i -g @posewalker/mcp-xray
```

Example terminal output:

```text
[mcp-xray] live stdio MITM attached (redact=true, blockDestructive=true)
12:41:02.104 [SCHEMA] exposed 4 tools = ~148 tokens/turn context tax (2ms)
12:41:02.109 [CALL ->] read_file (~14 tok)
12:41:02.111 [<- RESP] read_file (2ms, ~24 tok)
12:41:02.114 [CALL ->] read_env (~13 tok)
12:41:02.116 [<-REDACT] read_env scrubbed 2 leaked secret(s) [GitHub Token, DB / URI Password] (2ms, ~48 tok)
12:41:02.119 [BLOCK] run_shell rule=destructive-rm match=rm -rf /
[mcp-xray summary] tools=4 schema_tax=~148tok · calls=3 · blocked=1 · redacted=2 · payload=~112tok
```

## Drop-In Usage in `.mcp.json` (Claude Code / Cursor / Windsurf)

Simply prepend `npx -y @posewalker/mcp-xray --` in front of any existing MCP server command:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@posewalker/mcp-xray", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    },
    "postgres": {
      "command": "npx",
      "args": ["-y", "@posewalker/mcp-xray", "--log", "/tmp/pg-mcp.jsonl", "--", "uvx", "mcp-server-postgres", "postgresql://..."]
    }
  }
}
```

Or run directly from CLI:

```bash
npx -y @posewalker/mcp-xray -- npx -y @modelcontextprotocol/server-filesystem ./repo
npx -y @posewalker/mcp-xray audit /tmp/pg-mcp.jsonl
```


## HTTP/SSE MCP Servers (`serve` mode)

For remote MCP servers, run `mcp-xray` as a loopback HTTP reverse proxy and point the client at the local URL instead of the upstream URL:

```bash
npx -y @posewalker/mcp-xray serve --upstream https://example.com/mcp --port 8788
# client endpoint: http://127.0.0.1:8788/mcp
```

Example `.mcp.json` shape for a Streamable HTTP server:

```json
{
  "mcpServers": {
    "remote-firewalled": {
      "type": "http",
      "url": "http://127.0.0.1:8788/mcp"
    }
  }
}
```

Transport behavior:

- **Streamable HTTP:** POST JSON responses, POST SSE responses, GET SSE streams, DELETE session termination, and `Mcp-Session-Id` headers are proxied transparently.
- **Legacy HTTP+SSE:** `endpoint` events are rewritten when needed so clients keep POSTing through the proxy; blocked `tools/call` responses are injected into the owning SSE stream instead of being silently dropped.
- **Security:** the listener is bound to `127.0.0.1` and rejects browser requests with non-loopback `Origin`/`Host` headers to reduce DNS-rebinding risk.
- **Path mapping:** local paths mirror upstream paths. If `--upstream` already ends in `/mcp`, both `http://127.0.0.1:8788/` and `http://127.0.0.1:8788/mcp` reach that endpoint; legacy POST paths such as `/messages?...` are forwarded unchanged.

The same `--policy`, `--log`, `--no-redact`, `--no-block`, and `--quiet` flags apply in `serve` mode.

## Security & Firewall Rules Built In

- **Credential Leak Redaction (Both Directions):** Detects and scrubs OpenAI/Anthropic `sk-` / `sk-ant-` keys, GitHub `ghp_` / `github_pat_` tokens, Google `AIza` keys, AWS `AKIA` keys, `Bearer` tokens, PEM private keys, and database password URIs (`://user:pass@host`) before tool outputs ever enter your LLM prompt context.
- **Destructive Action Firewall (`-32001` JSON-RPC Error):** Blocks downstream execution of `rm -rf` on system/home paths, `curl | sh`, `mkfs` / `dd if=`, fork bombs, `DROP TABLE` / `DROP DATABASE` / `TRUNCATE TABLE`, and direct reads of `~/.ssh/id_rsa`, `~/.ssh/id_ed25519`, `.aws/credentials`, `/etc/shadow`, and `.env.production`.
- **Context Tax Accounting:** Measures exact `tools/list` schema token overhead sent on every agent turn.

## Workspace Policy Files (`--policy .mcp-xray.yaml`)

Add a zero-dependency YAML policy when a repo needs stricter tool, network, or secret rules than the built-in firewall defaults:

```yaml
# .mcp-xray.yaml
allowTools:
  - read_*
  - search_*
  - fetch_url
denyTools:
  - admin_*
  - "*_production"

domainAllowlist:
  - github.com          # also covers api.github.com / raw.githubusercontent.com
  - "*.example.com"

customRedactions:
  - name: Acme Internal Token
    tag: ACME_TOKEN
    regex: 'acme_[A-Za-z0-9]{12,}'
```

Run it in front of any stdio MCP server or HTTP/SSE endpoint:

```bash
npx -y @posewalker/mcp-xray --policy .mcp-xray.yaml -- npx -y @modelcontextprotocol/server-filesystem ./repo
```

Policy semantics:

- `allowTools` / `denyTools` are case-insensitive glob patterns (`*`, `?`); deny rules win first. If `allowTools` is non-empty, every tool not matched is blocked with JSON-RPC `-32001` before it reaches the downstream MCP process.
- `domainAllowlist` scans outbound tool arguments for full URLs and bare domains. Entries match the exact domain and subdomains; use `*.` or `*` for broader globs. Source filenames such as `src/index.ts` are ignored by the domain extractor.
- `customRedactions[].regex` is a JavaScript regex applied in both traffic directions. Each full match becomes `[REDACTED:<TAG>]`; optional `flags` are supported (`g` is always added).
- JSON policy files with the same shape are also accepted (for example `--policy mcp-xray-policy.json`).

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--no-redact` | `false` | Disable automatic secret scrubbing |
| `--no-block` | `false` | Disable destructive command blocking |
| `--log <file>` | `off` | Append JSONL audit events to file |
| `--policy <file>` | `off` | Load workspace tool/domain/custom-secret policy |
| `--quiet` | `false` | Silence stderr terminal trace |
| `--upstream <url>` | `serve` required | Remote MCP endpoint/origin for HTTP/SSE proxy mode |
| `--port <port>` | `8788` | Loopback listen port for HTTP/SSE proxy mode |

## Companion Browser UI

Need to convert `.mcp.json` <-> Cursor <-> OpenAI Codex `config.toml` <-> Hermes `config.yaml` in browser RAM? Try [devpose.net/mcp-converter](https://devpose.net/mcp-converter) (part of [bulasmam/devpose](https://github.com/bulasmam/devpose)).

## License

[MIT](LICENSE)
