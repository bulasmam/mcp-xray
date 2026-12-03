# @posewalker/mcp-xray — Live Stdio Firewall, Secret Redactor & Token Profiler for MCP Servers

[![npm version](https://img.shields.io/npm/v/@posewalker/mcp-xray.svg?color=9af8ac)](https://www.npmjs.com/package/@posewalker/mcp-xray)
[![License: MIT](https://img.shields.io/badge/License-MIT-9af8ac.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20Runtime-63c27b.svg)](#security--firewall-rules-built-in)

> **See what your MCP servers are actually executing, leaking, and costing in context tokens — before it reaches Claude Code, Cursor, Codex CLI, or Hermes.**

`mcp-xray` sits transparently between your coding agent and any stdio MCP server (`npx`, `uvx`, Python, Go, Node). Every `tools/list` and `tools/call` payload passes through an in-memory JSON-RPC 2.0 firewall with **zero runtime dependencies**.

```text
[Claude Code / Cursor / Codex]  <--stdio-->  [mcp-xray firewall]  <--stdio-->  [Any MCP Server]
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

## Security & Firewall Rules Built In

- **Credential Leak Redaction (Both Directions):** Detects and scrubs OpenAI/Anthropic `sk-` / `sk-ant-` keys, GitHub `ghp_` / `github_pat_` tokens, Google `AIza` keys, AWS `AKIA` keys, `Bearer` tokens, PEM private keys, and database password URIs (`://user:pass@host`) before tool outputs ever enter your LLM prompt context.
- **Destructive Action Firewall (`-32001` JSON-RPC Error):** Blocks downstream execution of `rm -rf` on system/home paths, `curl | sh`, `mkfs` / `dd if=`, fork bombs, `DROP TABLE` / `DROP DATABASE` / `TRUNCATE TABLE`, and direct reads of `~/.ssh/id_rsa`, `~/.ssh/id_ed25519`, `.aws/credentials`, `/etc/shadow`, and `.env.production`.
- **Context Tax Accounting:** Measures exact `tools/list` schema token overhead sent on every agent turn.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--no-redact` | `false` | Disable automatic secret scrubbing |
| `--no-block` | `false` | Disable destructive command blocking |
| `--log <file>` | `off` | Append JSONL audit events to file |
| `--quiet` | `false` | Silence stderr terminal trace |

## Companion Browser UI

Need to convert `.mcp.json` <-> Cursor <-> OpenAI Codex `config.toml` <-> Hermes `config.yaml` in browser RAM? Try [devpose.net/mcp-converter](https://devpose.net/mcp-converter) (part of [bulasmam/devpose](https://github.com/bulasmam/devpose)).

## License

[MIT](LICENSE)
