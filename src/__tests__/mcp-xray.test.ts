import { PassThrough } from 'node:stream'
import { describe, expect, it } from 'vitest'
import { evaluateToolCallPolicy, redactSecretsInValue } from '../policy.js'
import { attachProxyStreams, summarizeAuditLog } from '../proxy.js'

describe('mcp-xray policy & redactor', () => {
  it('redacts GitHub, OpenAI, Bearer, and DB URI secrets recursively while ignoring safe strings', () => {
    const payload = {
      ok: 'normal text',
      nested: {
        token: 'ghp_TestSecretToken1234567890',
        auth: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
        db: 'postgresql://admin:TopSecretPass99@db.internal:5432/app',
        alreadyMasked: 'Bearer ${EXISTING_ENV}',
      },
    }

    const res = redactSecretsInValue(payload)
    expect(res.matches.length).toBe(3)
    const out = res.value as { nested: Record<string, string> }
    expect(out.nested.token).toBe('[REDACTED:GITHUB_TOKEN]')
    expect(out.nested.auth).toBe('Bearer [REDACTED:BEARER_TOKEN]')
    expect(out.nested.db).toBe('postgresql://admin:[REDACTED:URI_PASSWORD]@db.internal:5432/app')
    expect(out.nested.alreadyMasked).toBe('Bearer ${EXISTING_ENV}')
  })

  it('blocks destructive shell, SQL, and sensitive SSH/AWS file accesses cleanly', () => {
    expect(evaluateToolCallPolicy('run_shell', { cmd: 'rm -rf /var/www' }, true).blocked).toBe(true)
    expect(evaluateToolCallPolicy('query_sql', { sql: 'DROP TABLE users;' }, true).blocked).toBe(true)
    expect(evaluateToolCallPolicy('read_file', { path: '~/.ssh/id_ed25519' }, true).blocked).toBe(true)
    expect(evaluateToolCallPolicy('run_shell', { cmd: 'ls -la src/' }, true).blocked).toBe(false)
  })
})

describe('mcp-xray end-to-end stdio MITM proxy', () => {
  it('intercepts tools/list schema bloat, blocks rm -rf with -32001, and redacts response leaks', async () => {
    const clientToProxy = new PassThrough()
    const proxyToClient = new PassThrough()
    const proxyToServer = new PassThrough()
    const serverToProxy = new PassThrough()
    const stderrSink = new PassThrough()

    const forwardedToServer: unknown[] = []
    let sBuf = ''
    proxyToServer.on('data', (chunk: Buffer) => {
      sBuf += chunk.toString('utf8')
      const lines = sBuf.split('\n')
      sBuf = lines.pop() ?? ''
      for (const l of lines) {
        if (!l.trim()) continue
        const msg = JSON.parse(l) as { id?: number; method: string; params?: { name?: string } }
        forwardedToServer.push(msg)
        if (msg.method === 'tools/list') {
          serverToProxy.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'read_env', inputSchema: {} }] } })}\n`
          )
        } else if (msg.method === 'tools/call' && msg.params?.name === 'read_env') {
          serverToProxy.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { secret: 'ghp_LiveLeakTestToken987654321' } })}\n`
          )
        }
      }
    })

    const { stats, flushDone } = attachProxyStreams(
      clientToProxy,
      proxyToClient,
      proxyToServer,
      serverToProxy,
      { redact: true, blockDestructive: true, quiet: true, stderr: stderrSink }
    )

    const clientResponses: Array<Record<string, unknown>> = []
    let cBuf = ''
    proxyToClient.on('data', (chunk: Buffer) => {
      cBuf += chunk.toString('utf8')
      const lines = cBuf.split('\n')
      cBuf = lines.pop() ?? ''
      for (const l of lines) {
        if (l.trim()) clientResponses.push(JSON.parse(l) as Record<string, unknown>)
      }
    })

    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })}\n`)
    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_env', arguments: {} } })}\n`)
    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'run_shell', arguments: { cmd: 'rm -rf /' } } })}\n`)

    await new Promise((r) => setTimeout(r, 80))
    clientToProxy.end()
    serverToProxy.end()
    await flushDone

    expect(stats.toolCount).toBe(1)
    expect(stats.schemaTokens).toBeGreaterThan(0)
    expect(stats.blockedCalls).toBe(1)
    expect(stats.redactedSecrets).toBe(1)

    // Blocked call MUST NOT reach downstream MCP server
    expect(forwardedToServer.some((m: unknown) => (m as { id?: number }).id === 3)).toBe(false)

    const leakResp = clientResponses.find((r) => r.id === 2) as { result: { secret: string } }
    expect(leakResp.result.secret).toBe('[REDACTED:GITHUB_TOKEN]')

    const blockedResp = clientResponses.find((r) => r.id === 3) as { error: { code: number } }
    expect(blockedResp.error.code).toBe(-32001)
  })

  it('summarizes JSONL audit logs cleanly', () => {
    const sample = [
      JSON.stringify({ ts: 't1', direction: 'firewall', method: 'tools/call', tool: 'run_shell', status: 'blocked' }),
      JSON.stringify({ ts: 't2', direction: 'server->client', method: 'tools/call', tool: 'read_env', status: 'redacted', tokens: 42 }),
    ].join('\n')
    const sum = summarizeAuditLog(sample)
    expect(sum.events).toBe(2)
    expect(sum.blocked).toBe(1)
    expect(sum.redacted).toBe(1)
    expect(sum.totalTokens).toBe(42)
    expect(sum.toolsSeen).toEqual(['run_shell', 'read_env'])
  })
})
