import http from 'node:http'
import { Readable } from 'node:stream'
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web'
import { afterEach, describe, expect, it } from 'vitest'
import { startHttpProxy, type RunningHttpProxy } from '../http.js'

const servers: http.Server[] = []
const proxies: RunningHttpProxy[] = []

async function listen(server: http.Server): Promise<number> {
  servers.push(server)
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve())
  })
  const address = server.address()
  return typeof address === 'object' && address ? address.port : 0
}

async function closeServer(server: http.Server): Promise<void> {
  server.closeAllConnections()
  await new Promise<void>((resolve) => server.close(() => resolve()))
}

afterEach(async () => {
  for (let proxy = proxies.pop(); proxy; proxy = proxies.pop()) await proxy.close()
  for (let server = servers.pop(); server; server = servers.pop()) await closeServer(server)
})

async function readBody(req: http.IncomingMessage): Promise<string> {
  let out = ''
  for await (const chunk of req) out += chunk
  return out
}

function postJson(url: string, payload: unknown, headers: Record<string, string> = {}) {
  return fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(payload),
  })
}

async function waitFor(predicate: () => boolean, timeoutMs = 1500): Promise<void> {
  const started = Date.now()
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error('timed out waiting for condition')
    await new Promise((resolve) => setTimeout(resolve, 10))
  }
}

describe('mcp-xray streamable HTTP transport proxy', () => {
  it('firewalls, redacts, and profiles JSON POST traffic before forwarding upstream', async () => {
    const upstreamHits: Array<{ id?: number; body: Record<string, unknown>; authorization?: string }> = []
    const upstream = http.createServer((req, res) => {
      void readBody(req).then((raw) => {
        const msg = JSON.parse(raw) as { id?: number; method?: string }
        if (req.url === '/mcp' && msg.method) {
          upstreamHits.push({ id: msg.id, body: msg, authorization: req.headers.authorization })
        }
        res.setHeader('content-type', 'application/json')
        if (msg.method === 'tools/list') {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [{ name: 'read_env', inputSchema: { type: 'object' } }] } }))
        } else {
          res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { secret: 'ghp_UpstreamLeakToken123456789' } }))
        }
      })
    })
    const upstreamPort = await listen(upstream)
    const proxy = await startHttpProxy(`http://127.0.0.1:${upstreamPort}/mcp`, {
      port: 0,
      redact: true,
      blockDestructive: true,
      quiet: true,
    })
    proxies.push(proxy)

    const listResp = await postJson(`${proxy.url}/mcp`, { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, {
      authorization: 'Bearer client-upstream-token',
    })
    expect(listResp.status).toBe(200)
    const callResp = await postJson(`${proxy.url}/mcp`, {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'read_env', arguments: { token: 'ghp_ClientArgumentToken123456789' } },
    })
    const callPayload = await callResp.json() as { result: { secret: string } }
    expect(callPayload.result.secret).toBe('[REDACTED:GITHUB_TOKEN]')

    const blockedResp = await postJson(`${proxy.url}/mcp`, {
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'run_shell', arguments: { cmd: 'rm -rf /' } },
    })
    const blockedPayload = await blockedResp.json() as { error: { code: number; message: string } }
    expect(blockedPayload.error.code).toBe(-32001)

    expect(upstreamHits).toHaveLength(2)
    expect(upstreamHits.some((hit) => hit.id === 3)).toBe(false)
    expect(upstreamHits[0].authorization).toBe('Bearer client-upstream-token')
    const forwardedCall = upstreamHits.find((hit) => hit.id === 2)?.body as {
      params: { arguments: { token: string } }
    }
    expect(forwardedCall.params.arguments.token).toBe('[REDACTED:GITHUB_TOKEN]')
    expect(proxy.stats.toolCount).toBe(1)
    expect(proxy.stats.blockedCalls).toBe(1)
    expect(proxy.stats.redactedSecrets).toBe(2)
  })

  it('inspects and rewrites JSON-RPC payloads inside SSE response streams without dropping event metadata', async () => {
    const upstream = http.createServer((req, res) => {
      void readBody(req).then((raw) => {
        const msg = JSON.parse(raw) as { id: number }
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
        res.write(`event: message\nid: evt-7\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { secret: 'ghp_SseLeakToken1234567890' } })}\n\n`)
        res.end()
      })
    })
    const upstreamPort = await listen(upstream)
    const proxy = await startHttpProxy(`http://127.0.0.1:${upstreamPort}/mcp`, {
      port: 0,
      redact: true,
      blockDestructive: true,
      quiet: true,
    })
    proxies.push(proxy)

    const resp = await postJson(`${proxy.url}/mcp`, { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'read_env', arguments: {} } })
    expect(resp.headers.get('content-type')).toContain('text/event-stream')
    const text = await resp.text()
    expect(text).toContain('event: message')
    expect(text).toContain('id: evt-7')
    expect(text).toContain('[REDACTED:GITHUB_TOKEN]')
    expect(text).not.toContain('ghp_SseLeakToken')
    expect(proxy.stats.redactedSecrets).toBe(1)
  })

  it('merges locally blocked batch responses with upstream batch responses', async () => {
    const upstreamBodies: unknown[] = []
    const upstream = http.createServer((req, res) => {
      void readBody(req).then((raw) => {
        const batch = JSON.parse(raw) as Array<{ id: number; method: string }>
        upstreamBodies.push(batch)
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(batch.map((msg) => ({ jsonrpc: '2.0', id: msg.id, result: { ok: true } }))))
      })
    })
    const upstreamPort = await listen(upstream)
    const proxy = await startHttpProxy(`http://127.0.0.1:${upstreamPort}/mcp`, {
      port: 0,
      redact: true,
      blockDestructive: true,
      quiet: true,
    })
    proxies.push(proxy)

    const resp = await postJson(`${proxy.url}/mcp`, [
      { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'src/index.ts' } } },
      { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'run_shell', arguments: { cmd: 'rm -rf /' } } },
    ])
    const payload = await resp.json() as Array<{ id: number; result?: unknown; error?: { code: number } }>
    expect(payload).toHaveLength(2)
    expect(payload.find((item) => item.id === 20)?.result).toEqual({ ok: true })
    expect(payload.find((item) => item.id === 21)?.error?.code).toBe(-32001)
    expect(upstreamBodies).toHaveLength(1)
    expect((upstreamBodies[0] as unknown[])).toHaveLength(1)
  })

  it('rejects browser traffic with a non-loopback Origin', async () => {
    const upstream = http.createServer((_req, res) => res.end('{}'))
    const upstreamPort = await listen(upstream)
    const proxy = await startHttpProxy(`http://127.0.0.1:${upstreamPort}/mcp`, {
      port: 0,
      redact: true,
      blockDestructive: true,
      quiet: true,
    })
    proxies.push(proxy)

    const resp = await fetch(`${proxy.url}/mcp`, { headers: { origin: 'https://evil.example.net' } })
    expect(resp.status).toBe(403)
  })
})

describe('mcp-xray legacy HTTP+SSE transport proxy', () => {
  it('injects blocked tool-call JSON-RPC errors into the owning legacy SSE stream', async () => {
    const upstreamPosts: unknown[] = []
    let upstreamSse: http.ServerResponse | undefined
    const upstream = http.createServer((req, res) => {
      if (req.method === 'GET' && req.url === '/sse') {
        upstreamSse = res
        res.writeHead(200, {
          'content-type': 'text/event-stream',
          'cache-control': 'no-cache',
          connection: 'keep-alive',
        })
        res.write('event: endpoint\ndata: /messages?sessionId=legacy-1\n\n')
        return
      }
      if (req.method === 'POST' && req.url?.startsWith('/messages')) {
        void readBody(req).then((raw) => {
          upstreamPosts.push(JSON.parse(raw))
          res.statusCode = 202
          res.end()
        })
        return
      }
      res.statusCode = 404
      res.end()
    })
    const upstreamPort = await listen(upstream)
    const proxy = await startHttpProxy(`http://127.0.0.1:${upstreamPort}`, {
      port: 0,
      redact: true,
      blockDestructive: true,
      quiet: true,
    })
    proxies.push(proxy)

    const sseResp = await fetch(`${proxy.url}/sse`)
    expect(sseResp.status).toBe(200)
    const sseBody = Readable.fromWeb(sseResp.body as NodeWebReadableStream<Uint8Array>)
    let sseText = ''
    sseBody.on('data', (chunk: Buffer) => {
      sseText += chunk.toString('utf8')
    })
    await waitFor(() => sseText.includes('sessionId=legacy-1'))

    const postResp = await postJson(`${proxy.url}/messages?sessionId=legacy-1`, {
      jsonrpc: '2.0',
      id: 30,
      method: 'tools/call',
      params: { name: 'run_shell', arguments: { cmd: 'rm -rf /' } },
    })
    expect(postResp.status).toBe(202)
    await waitFor(() => sseText.includes('-32001'))
    expect(upstreamPosts).toHaveLength(0)
    expect(sseText).toContain('event: message')
    upstreamSse?.end()
    sseBody.destroy()
  })
})
