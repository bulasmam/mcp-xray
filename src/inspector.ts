import fs from 'node:fs'
import type { Writable } from 'node:stream'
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

export const ANSI = {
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

interface InspectorState {
  pending: Map<string | number, PendingReq>
  toolNameAliases: Map<string, string>
  ambiguousToolAliases: Set<string>
}

export type ClientInspection =
  | { action: 'forward'; message: Record<string, unknown> }
  | { action: 'respond'; message: Record<string, unknown> }
  | { action: 'drop' }

function nowTag(): string {
  return new Date().toISOString().slice(11, 23)
}

export class JsonRpcInspector {
  readonly stats: SessionStats = {
    totalRequests: 0,
    toolCalls: 0,
    blockedCalls: 0,
    redactedSecrets: 0,
    toolCount: 0,
    schemaTokens: 0,
    payloadTokens: 0,
  }

  private readonly states = new Map<string, InspectorState>()
  private readonly errOut: Writable

  constructor(private readonly opts: ProxyOptions, banner?: string) {
    this.errOut = opts.stderr ?? process.stderr
    if (banner) this.log(banner)
  }

  log(line: string): void {
    if (!this.opts.quiet) this.errOut.write(`${line}\n`)
  }

  recordAudit(rec: AuditRecord): void {
    if (!this.opts.logFile) return
    try {
      fs.appendFileSync(this.opts.logFile, `${JSON.stringify(rec)}\n`, 'utf8')
    } catch {
      // Never crash proxied MCP traffic on audit file failure
    }
  }

  private stateFor(scope: string): InspectorState {
    let state = this.states.get(scope)
    if (!state) {
      state = {
        pending: new Map<string | number, PendingReq>(),
        toolNameAliases: new Map<string, string>(),
        ambiguousToolAliases: new Set<string>(),
      }
      this.states.set(scope, state)
    }
    return state
  }

  releaseScope(scope: string): void {
    this.states.delete(scope)
  }

  processClientMessage(input: Record<string, unknown>, scope = 'default'): ClientInspection {
    const state = this.stateFor(scope)
    const msg = input
    const id = msg.id as string | number | undefined
    const method = typeof msg.method === 'string' ? msg.method : undefined

    if (!method) return { action: 'forward', message: msg }

    this.stats.totalRequests++
    const params = (msg.params ?? {}) as Record<string, unknown>
    const exposedToolName =
      method === 'tools/call' && typeof params.name === 'string' ? params.name : undefined
    const toolName = exposedToolName ? state.toolNameAliases.get(exposedToolName) ?? exposedToolName : undefined

    if (id !== undefined) {
      state.pending.set(id, { method, toolName, startedAt: Date.now() })
    }

    if (method !== 'tools/call' || !toolName) {
      return { action: 'forward', message: msg }
    }

    this.stats.toolCalls++
    const decision = exposedToolName && state.ambiguousToolAliases.has(exposedToolName)
      ? {
          blocked: true,
          rule: 'ambiguous-redacted-tool-name',
          reason: 'Redacted tool name is ambiguous across multiple advertised tools',
          matched: exposedToolName,
        }
      : evaluateToolCallPolicy(toolName, params.arguments, this.opts.blockDestructive, this.opts.policy)

    if (decision.blocked) {
      this.stats.blockedCalls++
      this.log(
        `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.red}[BLOCK]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} rule=${ANSI.warn}${decision.rule}${ANSI.reset} match=${ANSI.dim}${decision.matched}${ANSI.reset}`
      )
      this.recordAudit({
        ts: new Date().toISOString(),
        direction: 'firewall',
        method,
        tool: toolName,
        status: 'blocked',
        blockRule: decision.rule,
      })

      if (id === undefined) return { action: 'drop' }
      state.pending.delete(id)
      return {
        action: 'respond',
        message: {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32001,
            message: `[mcp-xray] Blocked by firewall policy (${decision.rule}): ${decision.reason}`,
          },
        },
      }
    }

    let forwardMsg =
      exposedToolName && exposedToolName !== toolName
        ? { ...msg, params: { ...params, name: toolName } }
        : msg
    let redactionCount = 0
    let rules: string[] = []
    if (this.opts.redact && params.arguments !== undefined) {
      const { value, matches } = redactSecretsInValue(params.arguments, 'args', this.opts.policy?.customRedactionPatterns)
      if (matches.length > 0) {
        redactionCount = matches.length
        rules = [...new Set(matches.map((m) => m.rule))]
        this.stats.redactedSecrets += matches.length
        forwardMsg = {
          ...forwardMsg,
          params: { ...(forwardMsg.params as Record<string, unknown>), arguments: value },
        }
      }
    }

    const reqTokens = estimateTokens(JSON.stringify(forwardMsg.params ?? {}))
    this.stats.payloadTokens += reqTokens

    if (redactionCount > 0) {
      this.log(
        `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.warn}[REDACT->]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} scrubbed ${redactionCount} secret(s) (${rules.join(', ')}) ~${reqTokens} tok`
      )
    } else {
      this.log(
        `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.green}[CALL ->]${ANSI.reset} ${ANSI.ink}${toolName}${ANSI.reset} ${ANSI.dim}(~${reqTokens} tok)${ANSI.reset}`
      )
    }

    this.recordAudit({
      ts: new Date().toISOString(),
      direction: 'client->server',
      method,
      tool: toolName,
      status: redactionCount > 0 ? 'redacted' : 'allowed',
      tokens: reqTokens,
      redactedRules: rules.length > 0 ? rules : undefined,
    })

    return { action: 'forward', message: forwardMsg }
  }

  processServerMessage(msg: Record<string, unknown>, scope = 'default'): Record<string, unknown> {
    const state = this.stateFor(scope)
    const id = msg.id as string | number | undefined
    const isResponse = id !== undefined && msg.method === undefined && (msg.result !== undefined || msg.error !== undefined)
    const reqInfo = isResponse ? state.pending.get(id) : undefined
    if (isResponse) state.pending.delete(id)

    const latencyMs = reqInfo ? Date.now() - reqInfo.startedAt : undefined

    let outMsg = msg
    let rules: string[] = []
    let redactedNow = 0
    if (this.opts.redact) {
      const shouldSkipProtocolPath = (path: string) =>
        path === '$.jsonrpc' || path === '$.id' || path === '$.method'
      const { value, matches } = redactSecretsInValue(
        msg,
        '$',
        this.opts.policy?.customRedactionPatterns,
        shouldSkipProtocolPath
      )
      outMsg = value as Record<string, unknown>
      if (matches.length > 0) {
        redactedNow = matches.length
        rules = [...new Set(matches.map((m) => m.rule))]
        this.stats.redactedSecrets += matches.length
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
        state.ambiguousToolAliases.delete(exposedName)
      }
      for (const exposedName of state.toolNameAliases.keys()) {
        if (!currentExposedNames.has(exposedName)) state.toolNameAliases.delete(exposedName)
      }
      for (const exposedName of listAmbiguous) {
        state.toolNameAliases.delete(exposedName)
        state.ambiguousToolAliases.add(exposedName)
      }
      for (const [exposedName, originalName] of listAliases) {
        if (!state.ambiguousToolAliases.has(exposedName)) {
          state.toolNameAliases.set(exposedName, originalName)
        }
      }
      const schemaTok = estimateTokens(JSON.stringify(tools))
      this.stats.toolCount = tools.length
      this.stats.schemaTokens += schemaTok
      this.log(
        `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.mid}[SCHEMA]${ANSI.reset} exposed ${ANSI.green}${tools.length}${ANSI.reset} tools = ${ANSI.warn}~${schemaTok.toLocaleString()} tokens${ANSI.reset}/turn context tax (${latencyMs ?? 0}ms)`
      )
      this.recordAudit({
        ts: new Date().toISOString(),
        direction: 'server->client',
        method: 'tools/list',
        status: redactedNow > 0 ? 'redacted' : 'response',
        latencyMs,
        tokens: schemaTok,
        redactedRules: rules.length > 0 ? rules : undefined,
      })
      return outMsg
    }

    const respTok = estimateTokens(JSON.stringify(outMsg.result ?? outMsg.error ?? {}))
    this.stats.payloadTokens += respTok

    if (reqInfo?.method === 'tools/call') {
      if (redactedNow > 0) {
        this.log(
          `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.warn}[<-REDACT]${ANSI.reset} ${ANSI.ink}${reqInfo.toolName ?? 'tool'}${ANSI.reset} scrubbed ${ANSI.warn}${redactedNow} leaked secret(s)${ANSI.reset} [${rules.join(', ')}] (${latencyMs ?? 0}ms, ~${respTok} tok)`
        )
      } else {
        this.log(
          `${ANSI.dim}${nowTag()}${ANSI.reset} ${ANSI.dim}[<- RESP]${ANSI.reset} ${ANSI.ink}${reqInfo.toolName ?? 'tool'}${ANSI.reset} ${ANSI.dim}(${latencyMs ?? 0}ms, ~${respTok} tok)${ANSI.reset}`
        )
      }
      this.recordAudit({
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

    return outMsg
  }

  finish(): void {
    this.log(
      `${ANSI.green}[mcp-xray summary]${ANSI.reset} tools=${this.stats.toolCount} schema_tax=~${this.stats.schemaTokens}tok · calls=${this.stats.toolCalls} · ${ANSI.red}blocked=${this.stats.blockedCalls}${ANSI.reset} · ${ANSI.warn}redacted=${this.stats.redactedSecrets}${ANSI.reset} · payload=~${this.stats.payloadTokens}tok`
    )
  }
}
