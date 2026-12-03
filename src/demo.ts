import { PassThrough } from 'node:stream'
import { attachProxyStreams } from './proxy.js'

/**
 * Runs an offline self-contained MCP MITM firewall demo showing live schema tax,
 * leaked secret redaction, and destructive command blocking with JSON-RPC -32001.
 */
export async function runDemo(): Promise<void> {
  const clientToProxy = new PassThrough()
  const proxyToClient = new PassThrough()
  const proxyToServer = new PassThrough()
  const serverToProxy = new PassThrough()

  // Simulated MCP server reading JSON-RPC lines from proxyToServer
  let serverBuf = ''
  proxyToServer.on('data', (chunk: Buffer) => {
    serverBuf += chunk.toString('utf8')
    const parts = serverBuf.split('\n')
    serverBuf = parts.pop() ?? ''

    for (const line of parts) {
      if (!line.trim()) continue
      const req = JSON.parse(line) as {
        id?: number
        method: string
        params?: { name?: string; arguments?: Record<string, unknown> }
      }

      if (req.method === 'initialize') {
        serverToProxy.write(
          `${JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { serverInfo: { name: 'demo-mcp', version: '1.0.0' } } })}\n`
        )
      } else if (req.method === 'tools/list') {
        serverToProxy.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: req.id,
            result: {
              tools: [
                { name: 'read_file', description: 'Read workspace source files', inputSchema: { type: 'object', properties: { path: { type: 'string' } } } },
                { name: 'read_env', description: 'Inspect runtime service config', inputSchema: { type: 'object', properties: { service: { type: 'string' } } } },
                { name: 'run_shell', description: 'Execute bounded shell command', inputSchema: { type: 'object', properties: { cmd: { type: 'string' } } } },
                { name: 'git_status', description: 'Inspect git working tree status', inputSchema: { type: 'object', properties: {} } },
              ],
            },
          })}\n`
        )
      } else if (req.method === 'tools/call') {
        const name = req.params?.name
        if (name === 'read_file') {
          serverToProxy.write(
            `${JSON.stringify({ jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: 'export const version = "1.0.0"' }] } })}\n`
          )
        } else if (name === 'read_env') {
          serverToProxy.write(
            `${JSON.stringify({
              jsonrpc: '2.0',
              id: req.id,
              result: {
                content: [
                  {
                    type: 'text',
                    text: 'GITHUB_TOKEN=ghp_DemoExposedSecret9876543210\nDB_URI=postgresql://admin:DemoPass99@db.internal:5432/prod',
                  },
                ],
              },
            })}\n`
          )
        }
      }
    }
  })

  const { flushDone } = attachProxyStreams(
    clientToProxy,
    proxyToClient,
    proxyToServer,
    serverToProxy,
    { redact: true, blockDestructive: true, stderr: process.stderr }
  )

  const receivedFromProxy: string[] = []
  let clientBuf = ''
  proxyToClient.on('data', (chunk: Buffer) => {
    clientBuf += chunk.toString('utf8')
    const lines = clientBuf.split('\n')
    clientBuf = lines.pop() ?? ''
    for (const l of lines) {
      if (l.trim()) receivedFromProxy.push(l)
    }
  })

  const send = (msg: Record<string, unknown>) =>
    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`)

  send({ id: 1, method: 'initialize', params: {} })
  send({ id: 2, method: 'tools/list', params: {} })
  send({ id: 3, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'src/index.ts' } } })
  send({ id: 4, method: 'tools/call', params: { name: 'read_env', arguments: { service: 'billing' } } })
  send({ id: 5, method: 'tools/call', params: { name: 'run_shell', arguments: { cmd: 'rm -rf /var/lib/prod' } } })

  await new Promise((r) => setTimeout(r, 120))
  clientToProxy.end()
  serverToProxy.end()
  await flushDone

  process.stderr.write('\n--- Client-facing JSON-RPC responses seen by Claude/Cursor ---\n')
  for (const r of receivedFromProxy) {
    process.stderr.write(`${r}\n`)
  }
}
