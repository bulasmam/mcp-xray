import { spawn } from 'node:child_process'
import fs from 'node:fs'
import readline from 'node:readline'
import type { Readable, Writable } from 'node:stream'
import { evaluateToolCallPolicy, estimateTokens, redactSecretsInValue, type RuntimePolicy } from './policy.js'

export interface ProxyOptions {
  redact: boolean
  blockDestructive: boolean
  quiet?: boolean
  logFile?: string
  stderr?: Writable
  policy?: RuntimePolicy
}

export interface SessionStats {
  totalRequests: number
  toolCalls: number
  blockedCalls: number
  redactedSecrets: number
  toolCount: number
  schemaTokens: number
  payloadTokens: number
}

export interface AuditRecord {
  ts: string
  direction: 'client->server' | 'server->client' | 'firewall'
  method: string
  tool?: string
  status: 'allowed' | 'blocked' | 'redacted' | 'response'
  latencyMs?: number
  tokens?: number
  redactedRules?: string[]
  blockRule?: string
}

const ANSI = {
  reset: '\x1b[0m',
  green: '\x1b[38;2;154;248;172m',
  mid: '\x1b[38;2;99;194;123m',
  dim: '\x1b[38;2;88;130;100m',
  ink: '\x1b[38;2;228;245;232m',
  warn: '\x1b[38;2;255;214;102m',
  red: '\x1b[38;2;255;107;107m',
}

interface PendingReq {
  method: string
  toolName?: string
  startedAt: number
}

function nowTag(): string {
  return new Date().toISOString().slice(11, 23)
}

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
  const errOut = opts.stderr ?? process.stderr
  const pending = new Map<string | number, PendingReq>()
  const toolNameAliases = new Map<string, string>()
  const ambiguousToolAliases = new Set<string>()
  const stats: SessionStats = {
    totalRequests: 0,
    toolCalls: 0,
    blockedCalls: 0,
    redactedSecrets: 0,
    toolCount: 0,
    schemaTokens: 0,
    payloadTokens: 0,
  }

  const log = (line: string) => {
    if (!opts.quiet) errOut.write(`${line}\n`)
  }

  const recordAudit = (rec: AuditRecord) => {
    if (!opts.logFile) return
    try {
      fs.appendFileSync(opts.logFile, `${JSON.stringify(rec)}\n`, 'utf8')
    } catch {
      // Never crash proxied MCP traffic on audit file failure
    }
  }

  log(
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

      const id = msg.id as string | number | undefined
      const method = typeof msg.method === 'string' ? msg.method : undefined

      if (method) {
        stats.totalRequests++
        const params = (msg.params ?? {}) as Record<string, unknown>
        const exposedToolName =
          method === 'tools/call' && typeof params.name === 'string' ? params.name : undefined
        const toolName = exposedToolName ? toolNameAliases.get(exposedToolName) ?? exposedToolName : undefined

        if (id !== undefined) {
          pending.set(id, { method, toolName, startedAt: Date.now() })
        }

        if (method === 'tools/call' && toolName) {
          stats.toolCalls++
          const decision = exposedToolName && ambiguousToolAliases.has(exposedToolName)
            ? {
                blocked: true,
                rule: 'ambiguous-redacted-tool-name',
                reason: 'Redacted tool name is ambiguous across multiple advertised tools',
                matched: exposedToolName,
              }
            : evaluateToolCallPolicy(toolName, params.arguments, opts.blockDestructive, opts.policy)
          if (decision.blocked) {
            stats.blockedCalls++
            log(
              `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.red}[BLOCK]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} rule=${ANSI.warn}${decision.rule}${ANSI.reset} match=${ANSI.dim}${decision.matched}${ANSI.reset}`
            )
            recordAudit({
              ts: new Date().toISOString(),
              direction: 'firewall',
              method,
              tool: toolName,
              status: 'blocked',
              blockRule: decision.rule,
            })

            if (id !== undefined) {
              pending.delete(id)
              const errResp = {
                jsonrpc: '2.0',
                id,
                error: {
                  code: -32001,
                  message: `[mcp-xray] Blocked by firewall policy (${decision.rule}): ${decision.reason}`,
                },
              }
              clientOut.write(`${JSON.stringify(errResp)}\n`)
            }
            return
          }

          let forwardMsg =
            exposedToolName && exposedToolName !== toolName
              ? { ...msg, params: { ...params, name: toolName } }
              : msg
          let redactionCount = 0
          let rules: string[] = []
          if (opts.redact && params.arguments !== undefined) {
            const { value, matches } = redactSecretsInValue(params.arguments, 'args', opts.policy?.customRedactionPatterns)
            if (matches.length > 0) {
              redactionCount = matches.length
              rules = [...new Set(matches.map((m) => m.rule))]
              stats.redactedSecrets += matches.length
              forwardMsg = {
                ...forwardMsg,
                params: { ...(forwardMsg.params as Record<string, unknown>), arguments: value },
              }
            }
          }

          const reqTokens = estimateTokens(JSON.stringify(forwardMsg.params ?? {}))
          stats.payloadTokens += reqTokens

          if (redactionCount > 0) {
            log(
              `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.warn}[REDACT->]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} scrubbed ${redactionCount} secret(s) (${rules.join(', ')}) ~${reqTokens} tok`
            )
          } else {
            log(
              `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.green}[CALL ->]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} ${ANSI.dim}(~${reqTokens} tok)${ANSI.reset}`
            )
          }

          recordAudit({
            ts: new Date().toISOString(),
            direction: 'client->server',
            method,
            tool: toolName,
            status: redactionCount > 0 ? 'redacted' : 'allowed',
            tokens: reqTokens,
            redactedRules: rules.length > 0 ? rules : undefined,
          })

          serverIn.write(`${JSON.stringify(forwardMsg)}\n`)
          return
        }
      }

      serverIn.write(`${line}\n`)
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

      const id = msg.id as string | number | undefined
      const reqInfo = id !== undefined ? pending.get(id) : undefined
      if (id !== undefined) pending.delete(id)

      const latencyMs = reqInfo ? Date.now() - reqInfo.startedAt : undefined

      let outMsg = msg
      let rules: string[] = []
      let redactedNow = 0
      if (opts.redact) {
        const shouldSkipProtocolPath = (path: string) =>
          path === '$.jsonrpc' || path === '$.id' || path === '$.method'
        const { value, matches } = redactSecretsInValue(
          msg,
          '$',
          opts.policy?.customRedactionPatterns,
          shouldSkipProtocolPath
        )
        outMsg = value as Record<string, unknown>
        if (matches.length > 0) {
          redactedNow = matches.length
          rules = [...new Set(matches.map((m) => m.rule))]
          stats.redactedSecrets += matches.length
        }
      }

      if (reqInfo?.method === 'tools/list' && outMsg.result && typeof outMsg.result === 'object') {
        const resultObj = outMsg.result as { tools?: unknown[] }
        const tools = Array.isArray(resultObj.tools) ? resultObj.tools : []
        const originalResult =
          msg.result && typeof msg.result === 'object' ? (msg.result as { tools?: unknown[] }) : undefined
        const originalTools = originalResult && Array.isArray(originalResult.tools) ? originalResult.tools : []
        const listAliases = new Map<string, string>()
        const listAmbiguous = new Set<string>()
        const currentExposedNames = new Set<string>()
        for (let i = 0; i < tools.length; i++) {
          const exposed = tools[i] as { name?: unknown }
          const original = originalTools[i] as { name?: unknown } | undefined
          if (typeof exposed?.name !== 'string' || typeof original?.name !== 'string') continue
          currentExposedNames.add(exposed.name)
          if (exposed.name === original.name || listAmbiguous.has(exposed.name)) continue
          const priorOriginal = listAliases.get(exposed.name)
          if (priorOriginal !== undefined && priorOriginal !== original.name) {
            listAliases.delete(exposed.name)
            listAmbiguous.add(exposed.name)
          } else {
            listAliases.set(exposed.name, original.name)
          }
        }
        for (const exposedName of currentExposedNames) {
          ambiguousToolAliases.delete(exposedName)
        }
        for (const exposedName of listAmbiguous) {
          toolNameAliases.delete(exposedName)
          ambiguousToolAliases.add(exposedName)
        }
        for (const [exposedName, originalName] of listAliases) {
          if (!ambiguousToolAliases.has(exposedName)) {
            toolNameAliases.set(exposedName, originalName)
          }
        }
        const schemaTok = estimateTokens(JSON.stringify(tools))
        stats.toolCount = tools.length
        stats.schemaTokens += schemaTok
        log(
          `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.mid}[SCHEMA]${ANSI.reset} exposed ${ANSI.green}${tools.length}${ANSI.reset} tools = ${ANSI.warn}~${schemaTok.toLocaleString()} tokens${ANSI.reset}/turn context tax (${latencyMs ?? 0}ms)`
        )
        recordAudit({
          ts: new Date().toISOString(),
          direction: 'server->client',
          method: 'tools/list',
          status: redactedNow > 0 ? 'redacted' : 'response',
          latencyMs,
          tokens: schemaTok,
          redactedRules: rules.length > 0 ? rules : undefined,
        })
        clientOut.write(`${JSON.stringify(outMsg)}\n`)
        return
      }

      const respTok = estimateTokens(JSON.stringify(outMsg.result ?? outMsg.error ?? {}))
      stats.payloadTokens += respTok

      if (reqInfo?.method === 'tools/call') {
        if (redactedNow > 0) {
          log(
            `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.warn}[<-REDACT]${ANSI.reset} ${ANSI.ink}${reqInfo.toolName ?? 'tool'}${ANSI.reset} scrubbed ${ANSI.warn}${redactedNow} leaked secret(s)${ANSI.reset} [${rules.join(', ')}] (${latencyMs ?? 0}ms, ~${respTok} tok)`
          )
        } else {
          log(
            `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.dim}[<- RESP]${ANSI.reset} ${ANSI.ink}${reqInfo.toolName ?? 'tool'}${ANSI.reset} ${ANSI.dim}(${latencyMs ?? 0}ms, ~${respTok} tok)${ANSI.reset}`
          )
        }
        recordAudit({
          ts: new Date().toISOString(),
          direction: 'server->client',
          method: 'tools/call',
          tool: reqInfo.toolName,
          status: redactedNow > 0 ? 'redacted' : 'response',
          latencyMs,
          tokens: respTok,
          redactedRules: rules.length > 0 ? rules : undefined,
        })
      }

      clientOut.write(`${JSON.stringify(outMsg)}\n`)
    })

    rlServer.on('close', () => resolve())
  })

  const flushDone = Promise.all([clientDone, serverDone]).then(() => {
    log(
      `${ANSI.green}[mcp-xray summary]${ANSI.reset} tools=${stats.toolCount} schema_tax=~${stats.schemaTokens}tok · calls=${stats.toolCalls} · ${ANSI.red}blocked=${stats.blockedCalls}${ANSI.reset} · ${ANSI.warn}redacted=${stats.redactedSecrets}${ANSI.reset} · payload=~${stats.payloadTokens}tok`
    )
  })

  return { stats, flushDone }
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
