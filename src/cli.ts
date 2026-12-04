#!/usr/bin/env node
import fs from 'node:fs'
import { loadPolicyFile } from './config.js'
import { runDemo } from './demo.js'
import { startHttpProxy } from './http.js'
import { runStdioProxy, summarizeAuditLog } from './proxy.js'
import type { RuntimePolicy } from './policy.js'

const HELP = `mcp-xray — Live stdio/HTTP/SSE JSON-RPC firewall & secret redactor for MCP servers

Usage:
  mcp-xray [options] -- <mcp-command> [args...]
  mcp-xray serve --upstream <url> [options]
  mcp-xray demo
  mcp-xray audit <trace.jsonl>

Options:
  --no-redact     Disable automatic API key / URI credential redaction
  --no-block      Disable blocking destructive shell / SQL / SSH tool calls
  --log <file>    Append JSONL audit events to <file>
  --policy <file> Load workspace policy (.mcp-xray.yaml or JSON)
  --port <port>   HTTP/SSE proxy listen port for serve mode (default: 8788)
  --quiet         Suppress live terminal trace output on stderr
  -h, --help      Show this help message

Examples:
  npx -y @posewalker/mcp-xray -- npx -y @modelcontextprotocol/server-github
  npx -y @posewalker/mcp-xray --log trace.jsonl -- uvx mcp-server-postgres postgresql://...
  npx -y @posewalker/mcp-xray --policy .mcp-xray.yaml -- npx -y @modelcontextprotocol/server-github
  npx -y @posewalker/mcp-xray serve --upstream https://example.com/mcp --port 8788
  npx -y @posewalker/mcp-xray demo
`

async function main() {
  const argv = process.argv.slice(2)
  if (argv.length === 0 || argv.includes('-h') || argv.includes('--help')) {
    process.stdout.write(HELP)
    return
  }

  if (argv[0] === 'demo') {
    await runDemo()
    return
  }


  if (argv[0] === 'serve') {
    let redact = true
    let blockDestructive = true
    let quiet = false
    let logFile: string | undefined
    let policyFile: string | undefined
    let upstream: string | undefined
    let port = 8788

    const args = argv.slice(1)
    for (let i = 0; i < args.length; i++) {
      const f = args[i]
      const value = () => {
        const next = args[i + 1]
        if (!next || next.startsWith('--')) {
          process.stderr.write(`[mcp-xray] Missing value for ${f}\n`)
          process.exit(1)
        }
        i++
        return next
      }
      if (f === '--no-redact') redact = false
      else if (f === '--no-block') blockDestructive = false
      else if (f === '--quiet') quiet = true
      else if (f === '--log') logFile = value()
      else if (f === '--policy') policyFile = value()
      else if (f === '--upstream') upstream = value()
      else if (f === '--port') port = Number(value())
      else {
        process.stderr.write(`[mcp-xray] Unknown serve option: ${f}\n`)
        process.exit(1)
      }
    }

    if (!upstream) {
      process.stderr.write('[mcp-xray] Missing --upstream <url> for HTTP/SSE serve mode.\n')
      process.exit(1)
    }
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      process.stderr.write('[mcp-xray] Invalid --port value.\n')
      process.exit(1)
    }

    let policy: RuntimePolicy | undefined
    if (policyFile) {
      try {
        policy = loadPolicyFile(policyFile)
      } catch (err) {
        process.stderr.write(`[mcp-xray] ${(err as Error).message}\n`)
        process.exit(1)
      }
    }

    try {
      const running = await startHttpProxy(upstream, {
        redact,
        blockDestructive,
        quiet,
        logFile,
        policy,
        port,
      })

      await new Promise<void>((resolve) => {
        const shutdown = () => resolve()
        process.once('SIGINT', shutdown)
        process.once('SIGTERM', shutdown)
      })
      await running.close()
      return
    } catch (err) {
      process.stderr.write(`[mcp-xray] ${(err as Error).message}\n`)
      process.exit(1)
    }
  }

  if (argv[0] === 'audit') {
    const file = argv[1]
    if (!file || !fs.existsSync(file)) {
      process.stderr.write(`Usage: mcp-xray audit <existing-trace.jsonl>\n`)
      process.exit(1)
    }
    const summary = summarizeAuditLog(fs.readFileSync(file, 'utf8'))
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`)
    return
  }

  let redact = true
  let blockDestructive = true
  let quiet = false
  let logFile: string | undefined
  let policyFile: string | undefined

  const sepIdx = argv.indexOf('--')
  const flagSlice = sepIdx >= 0 ? argv.slice(0, sepIdx) : argv
  const cmdSlice = sepIdx >= 0 ? argv.slice(sepIdx + 1) : []

  for (let i = 0; i < flagSlice.length; i++) {
    const f = flagSlice[i]
    if (f === '--no-redact') redact = false
    else if (f === '--no-block') blockDestructive = false
    else if (f === '--quiet') quiet = true
    else if (f === '--log' && flagSlice[i + 1]) {
      logFile = flagSlice[++i]
    } else if (f === '--policy') {
      const next = flagSlice[i + 1]
      if (!next || next.startsWith('--')) {
        process.stderr.write('[mcp-xray] Missing value for --policy. Refusing to start without workspace enforcement.\n')
        process.exit(1)
      }
      policyFile = next
      i++
    } else if (sepIdx < 0 && !f.startsWith('-')) {
      cmdSlice.push(...flagSlice.slice(i))
      break
    }
  }

  if (cmdSlice.length === 0) {
    process.stderr.write('[mcp-xray] Missing target MCP server command. Run `mcp-xray --help`.\n')
    process.exit(1)
  }

  let policy: RuntimePolicy | undefined
  if (policyFile) {
    try {
      policy = loadPolicyFile(policyFile)
    } catch (err) {
      process.stderr.write(`[mcp-xray] ${(err as Error).message}\n`)
      process.exit(1)
    }
  }

  const [cmd, ...args] = cmdSlice
  const code = await runStdioProxy(cmd, args, {
    redact,
    blockDestructive,
    quiet,
    logFile,
    policy,
  })
  process.exit(code)
}

void main()
