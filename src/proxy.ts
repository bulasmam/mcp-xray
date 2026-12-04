import { spawn } from 'node:child_process'
import readline from 'node:readline'
import type { Readable, Writable } from 'node:stream'
import { ANSI, JsonRpcInspector, type AuditRecord, type ProxyOptions, type SessionStats } from './inspector.js'

export type { AuditRecord, ProxyOptions, SessionStats }

/**
 * Attaches transparent JSON-RPC 2.0 inspection, secret redaction, token accounting,
 * and destructive-policy enforcement between client streams and an MCP server's stdio pipes.
 */
export function attachProxyStreams(
  clientIn: Readable,
  clientOut: Writable,
  serverIn: Writable,
  serverOut: Readable,
  opts: ProxyOptions
): { stats: SessionStats; flushDone: Promise<void> } {
  const inspector = new JsonRpcInspector(
    opts,
    `${ANSI.green}[mcp-xray]${ANSI.reset} ${ANSI.dim}live stdio MITM attached (redact=${opts.redact}, blockDestructive=${opts.blockDestructive}, policy=${opts.policy?.source ?? 'off'})${ANSI.reset}`
  )

  const rlClient = readline.createInterface({ input: clientIn, crlfDelay: Infinity })
  const rlServer = readline.createInterface({ input: serverOut, crlfDelay: Infinity })

  const clientDone = new Promise<void>((resolve) => {
    rlClient.on('line', (line) => {
      const trimmed = line.trim()
      if (!trimmed) return

      let msg: Record<string, unknown>
      try {
        msg = JSON.parse(trimmed) as Record<string, unknown>
      } catch {
        serverIn.write(`${line}\n`)
        return
      }

      const inspection = inspector.processClientMessage(msg)
      if (inspection.action === 'forward') {
        serverIn.write(`${JSON.stringify(inspection.message)}\n`)
      } else if (inspection.action === 'respond') {
        clientOut.write(`${JSON.stringify(inspection.message)}\n`)
      }
    })

    rlClient.on('close', () => {
      try {
        serverIn.end()
      } catch {
        // Ignore already closed stream
      }
      resolve()
    })
  })

  const serverDone = new Promise<void>((resolve) => {
    rlServer.on('line', (line) => {
      const trimmed = line.trim()
      if (!trimmed) return

      let msg: Record<string, unknown>
      try {
        msg = JSON.parse(trimmed) as Record<string, unknown>
      } catch {
        clientOut.write(`${line}\n`)
        return
      }

      clientOut.write(`${JSON.stringify(inspector.processServerMessage(msg))}\n`)
    })

    rlServer.on('close', () => resolve())
  })

  const flushDone = Promise.all([clientDone, serverDone]).then(() => {
    inspector.finish()
  })

  return { stats: inspector.stats, flushDone }
}

/**
 * Spawns a real child MCP server and wraps its stdio pipes inside mcp-xray.
 */
export async function runStdioProxy(
  command: string,
  args: string[],
  opts: ProxyOptions
): Promise<number> {
  const child = spawn(command, args, {
    stdio: ['pipe', 'pipe', 'inherit'],
    shell: process.platform === 'win32',
  })

  const { flushDone } = attachProxyStreams(
    process.stdin,
    process.stdout,
    child.stdin,
    child.stdout,
    opts
  )

  const exitCode = await new Promise<number>((resolve) => {
    child.on('exit', (code) => resolve(code ?? 0))
    child.on('error', (err) => {
      process.stderr.write(`[mcp-xray] Failed to spawn "${command}": ${err.message}\n`)
      resolve(1)
    })
  })

  await flushDone
  return exitCode
}

export function summarizeAuditLog(jsonl: string): {
  events: number
  blocked: number
  redacted: number
  totalTokens: number
  toolsSeen: string[]
} {
  let events = 0
  let blocked = 0
  let redacted = 0
  let totalTokens = 0
  const tools = new Set<string>()

  for (const line of jsonl.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    try {
      const rec = JSON.parse(trimmed) as AuditRecord
      events++
      if (rec.status === 'blocked') blocked++
      if (rec.status === 'redacted') redacted++
      if (typeof rec.tokens === 'number') totalTokens += rec.tokens
      if (rec.tool) tools.add(rec.tool)
    } catch {
      // Ignore malformed line
    }
  }

  return { events, blocked, redacted, totalTokens, toolsSeen: [...tools] }
}
