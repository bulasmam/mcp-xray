import http from 'node:http'
import type { Socket } from 'node:net'
import { PassThrough, pipeline, Readable } from 'node:stream'
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web'
import { ANSI, JsonRpcInspector, type ProxyOptions, type SessionStats } from './inspector.js'
import { SseTransform } from './sse.js'

const MAX_BODY_BYTES = 32 * 1024 * 1024

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'content-encoding',
  'content-length',
  'host',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

export interface HttpProxyOptions extends ProxyOptions {
  port: number
}

export interface RunningHttpProxy {
  url: string
  port: number
  stats: SessionStats
  close: () => Promise<void>
}

interface ClientPayloadResult {
  forwardText?: string
  localResponses: Record<string, unknown>[]
  batch: boolean
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function writePlain(res: http.ServerResponse, status: number, body: string, contentType = 'text/plain; charset=utf-8'): void {
  if (!res.headersSent) res.setHeader('content-type', contentType)
  res.statusCode = status
  res.end(body)
}

function writeJson(res: http.ServerResponse, status: number, payload: unknown): void {
  writePlain(res, status, JSON.stringify(payload), 'application/json')
}

function formatSseMessage(message: unknown): string {
  return `event: message\ndata: ${JSON.stringify(message)}\n\n`
}

function extractLegacySessionKey(endpointOrUrl: string): string | undefined {
  try {
    const parsed = new URL(endpointOrUrl, 'http://mcp-xray.local')
    return (
      parsed.searchParams.get('sessionId') ??
      parsed.searchParams.get('session_id') ??
      parsed.searchParams.get('session') ??
      undefined
    )
  } catch {
    return undefined
  }
}

type LegacyWriter = (message: Record<string, unknown>) => boolean

class LegacySseSessions {
  private readonly writers = new Map<string, LegacyWriter>()

  register(endpointPayload: string, writer: LegacyWriter): string | undefined {
    const key = extractLegacySessionKey(endpointPayload)
    if (key) this.writers.set(key, writer)
    return key
  }

  unregister(key: string | undefined, writer: LegacyWriter): void {
    if (key && this.writers.get(key) === writer) this.writers.delete(key)
  }

  send(endpointUrl: string, message: Record<string, unknown>): boolean {
    const key = extractLegacySessionKey(endpointUrl)
    if (!key) return false
    const writer = this.writers.get(key)
    if (!writer) return false
    try {
      return writer(message)
    } catch {
      return false
    }
  }
}

class RequestBodyTooLargeError extends Error {}

async function readRequestBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    size += buf.length
    if (size > MAX_BODY_BYTES) throw new RequestBodyTooLargeError(`request body exceeds ${MAX_BODY_BYTES} bytes`)
    chunks.push(buf)
  }
  return Buffer.concat(chunks)
}

async function readUpstreamTextWithLimit(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return ''
  const stream = Readable.fromWeb(response.body as NodeWebReadableStream<Uint8Array>)
  const chunks: Buffer[] = []
  let size = 0
  try {
    for await (const chunk of stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      size += buf.length
      if (size > maxBytes) throw new Error(`upstream response body exceeds ${maxBytes} bytes`)
      chunks.push(buf)
    }
  } catch (err) {
    stream.destroy()
    throw err
  }
  return Buffer.concat(chunks).toString('utf8')
}

function outboundHeaders(req: http.IncomingMessage): Headers {
  const headers = new Headers()
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || HOP_BY_HOP_HEADERS.has(name.toLowerCase())) continue
    if (Array.isArray(value)) {
      for (const item of value) headers.append(name, item)
    } else {
      headers.set(name, value)
    }
  }
  headers.set('accept-encoding', 'identity')
  return headers
}

function copyResponseHeaders(upstream: Response, res: http.ServerResponse): void {
  for (const [name, value] of upstream.headers.entries()) {
    const lower = name.toLowerCase()
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === 'content-encoding') continue
    res.setHeader(name, value)
  }
}

function upstreamRequestUrl(upstream: URL, reqUrl: string | undefined): URL {
  const incoming = new URL(reqUrl ?? '/', 'http://mcp-xray.local')
  const target = new URL(upstream.toString())
  target.hash = ''
  if (incoming.pathname !== '/') {
    target.pathname = incoming.pathname
    if (incoming.search) target.search = incoming.search
  } else if (incoming.search) {
    target.search = incoming.search
  }
  return target
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '')
  return normalized === 'localhost' || normalized.endsWith('.localhost') || normalized === '127.0.0.1' || normalized === '::1'
}

function allowsLocalBrowserOrigin(req: http.IncomingMessage): boolean {
  const host = req.headers.host
  if (host) {
    try {
      if (!isLoopbackHost(new URL(`http://${host}`).hostname)) return false
    } catch {
      return false
    }
  }

  const origin = req.headers.origin
  if (!origin) return true
  try {
    return isLoopbackHost(new URL(origin).hostname)
  } catch {
    return false
  }
}

function rewriteEndpointPayload(payload: string, localOrigin: string): string {
  const trimmed = payload.trim()
  if (!/^https?:\/\//i.test(trimmed)) return payload
  try {
    const parsed = new URL(trimmed)
    return `${localOrigin}${parsed.pathname}${parsed.search}${parsed.hash}`
  } catch {
    return payload
  }
}

function processServerPayload(inspector: JsonRpcInspector, payload: unknown): unknown {
  if (Array.isArray(payload)) {
    return payload.map((item) => (isRecord(item) ? inspector.processServerMessage(item) : item))
  }
  return isRecord(payload) ? inspector.processServerMessage(payload) : payload
}

function processClientPayload(inspector: JsonRpcInspector, payload: unknown): ClientPayloadResult {
  const localResponses: Record<string, unknown>[] = []
  const inspectOne = (item: unknown): { forward?: unknown } => {
    if (!isRecord(item)) return { forward: item }
    const inspected = inspector.processClientMessage(item)
    if (inspected.action === 'forward') return { forward: inspected.message }
    if (inspected.action === 'respond') localResponses.push(inspected.message)
    return {}
  }

  if (Array.isArray(payload)) {
    const forwardItems: unknown[] = []
    for (const item of payload) {
      const result = inspectOne(item)
      if ('forward' in result) forwardItems.push(result.forward)
    }
    return {
      forwardText: forwardItems.length > 0 ? JSON.stringify(forwardItems) : undefined,
      localResponses,
      batch: true,
    }
  }

  const result = inspectOne(payload)
  return {
    forwardText: 'forward' in result ? JSON.stringify(result.forward) : undefined,
    localResponses,
    batch: false,
  }
}

function responsePayloadWithBlockedResponses(
  processed: unknown,
  localResponses: Record<string, unknown>[],
  batch: boolean
): unknown {
  if (localResponses.length === 0) return processed
  if (!batch) return localResponses[0]
  const upstreamItems = Array.isArray(processed) ? processed : [processed]
  return [...upstreamItems, ...localResponses]
}

function localResponsePayload(localResponses: Record<string, unknown>[], batch: boolean): unknown {
  return batch ? localResponses : localResponses[0]
}

export async function startHttpProxy(upstreamRaw: string, opts: HttpProxyOptions): Promise<RunningHttpProxy> {
  const upstream = new URL(upstreamRaw)
  if (upstream.protocol !== 'http:' && upstream.protocol !== 'https:') {
    throw new Error('upstream must be an http:// or https:// URL')
  }

  const inspector = new JsonRpcInspector(opts)
  const legacySessions = new LegacySseSessions()
  const host = '127.0.0.1'

  const injectLegacyResponses = (
    target: URL,
    messages: Record<string, unknown>[]
  ): Record<string, unknown>[] => {
    if (messages.length === 0) return messages
    return messages.filter((message) => !legacySessions.send(target.toString(), message))
  }

  const handle = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    if (!allowsLocalBrowserOrigin(req)) {
      writePlain(res, 403, 'mcp-xray only accepts loopback MCP clients\n')
      return
    }

    const method = (req.method ?? 'GET').toUpperCase()
    if ((method === 'POST' || method === 'PUT' || method === 'PATCH') && req.headers['content-encoding']) {
      writePlain(res, 415, 'mcp-xray does not proxy compressed JSON-RPC request bodies\n')
      return
    }
    const target = upstreamRequestUrl(upstream, req.url)
    let body: Buffer | undefined
    if (method !== 'GET' && method !== 'HEAD') {
      try {
        body = await readRequestBody(req)
      } catch (err) {
        if (err instanceof RequestBodyTooLargeError) {
          writePlain(res, 413, 'mcp-xray request body is too large\n')
          return
        }
        throw err
      }
    }

    let outboundBody: string | Buffer | undefined = body
    let localResponses: Record<string, unknown>[] = []
    let batch = false

    if (method === 'POST' && body && body.length > 0) {
      const text = body.toString('utf8')
      let parsed: unknown
      let isJson = true
      try {
        parsed = JSON.parse(text)
      } catch {
        isJson = false
      }

      if (isJson) {
        const processed = processClientPayload(inspector, parsed)
        outboundBody = processed.forwardText
        localResponses = injectLegacyResponses(target, processed.localResponses)
        batch = processed.batch

        if (processed.forwardText === undefined) {
          if (localResponses.length > 0) {
            writeJson(res, 200, localResponsePayload(localResponses, batch))
          } else {
            res.statusCode = 202
            res.end()
          }
          return
        }
      }
    }

    const abortController = new AbortController()
    res.once('close', () => {
      if (!res.writableEnded) abortController.abort()
    })

    const upstreamResponse = await fetch(target, {
      method,
      headers: outboundHeaders(req),
      body: outboundBody as BodyInit | undefined,
      redirect: 'manual',
      signal: abortController.signal,
    })

    copyResponseHeaders(upstreamResponse, res)
    res.statusCode = upstreamResponse.status

    if (method === 'HEAD' || upstreamResponse.status === 204 || upstreamResponse.status === 304) {
      res.end()
      return
    }

    if (localResponses.length > 0 && upstreamResponse.status === 202) {
      writeJson(res, 200, localResponsePayload(localResponses, batch))
      return
    }

    const contentType = (upstreamResponse.headers.get('content-type') ?? '').toLowerCase()

    if (contentType.includes('text/event-stream') && upstreamResponse.body) {
      res.flushHeaders()
      const nodeBody = Readable.fromWeb(upstreamResponse.body as NodeWebReadableStream<Uint8Array>)
      const output = new PassThrough()
      let endpointKey: string | undefined
      let endpointWriter: LegacyWriter | undefined

      output.pipe(res)
      for (const message of localResponses) {
        output.write(formatSseMessage(message))
      }

      const transform = new SseTransform((payload, eventName) => {
        if (eventName === 'endpoint') {
          endpointWriter = (message) => {
            if (output.destroyed || output.writableEnded) return false
            return output.write(formatSseMessage(message))
          }
          endpointKey = legacySessions.register(payload, endpointWriter)
          const localAddress = server.address()
          const localPort = typeof localAddress === 'object' && localAddress ? localAddress.port : opts.port
          const hostHeader = req.headers.host ?? `127.0.0.1:${localPort}`
          return rewriteEndpointPayload(payload, `http://${hostHeader}`)
        }

        try {
          return JSON.stringify(processServerPayload(inspector, JSON.parse(payload)))
        } catch {
          return payload
        }
      })

      res.on('close', () => {
        if (endpointKey && endpointWriter) legacySessions.unregister(endpointKey, endpointWriter)
        nodeBody.destroy()
        output.destroy()
      })

      pipeline(nodeBody, transform, output, (err) => {
        if (err && !res.destroyed) res.destroy(err)
      })
      return
    }

    if ((contentType.includes('application/json') || contentType.includes('+json')) && upstreamResponse.body) {
      const text = await readUpstreamTextWithLimit(upstreamResponse, MAX_BODY_BYTES)
      let out = text
      try {
        let processed = processServerPayload(inspector, JSON.parse(text))
        processed = responsePayloadWithBlockedResponses(processed, localResponses, batch)
        out = JSON.stringify(processed)
      } catch {
        // Preserve non-JSON bodies even when the upstream mislabels them.
      }
      res.end(out)
      return
    }

    if (!upstreamResponse.body) {
      res.end()
      return
    }
    pipeline(Readable.fromWeb(upstreamResponse.body as NodeWebReadableStream<Uint8Array>), res, (err) => {
      if (err && !res.destroyed) res.destroy(err)
    })
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      if (!res.headersSent) {
        writePlain(res, 502, `[mcp-xray] upstream proxy error: ${(err as Error).message}\n`)
      } else if (!res.destroyed) {
        res.destroy(err as Error)
      }
    })
  })

  const sockets = new Set<Socket>()
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(opts.port, host, () => {
      server.off('error', reject)
      resolve()
    })
  })

  const address = server.address()
  const boundPort = typeof address === 'object' && address ? address.port : opts.port
  const url = `http://${host}:${boundPort}`

  inspector.log(
    `${ANSI.green}[mcp-xray]${ANSI.reset} ${ANSI.dim}live HTTP/SSE MITM listening on ${url} -> ${upstream.origin}${upstream.pathname === '/' ? '' : upstream.pathname} (redact=${opts.redact}, blockDestructive=${opts.blockDestructive}, policy=${opts.policy?.source ?? 'off'})${ANSI.reset}`
  )

  let closed = false
  return {
    url,
    port: boundPort,
    stats: inspector.stats,
    close: async () => {
      if (closed) return
      closed = true
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => server.close(() => resolve()))
      inspector.finish()
    },
  }
}
