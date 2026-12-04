import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { PassThrough } from 'node:stream'
import { afterEach, describe, expect, it } from 'vitest'
import { loadPolicyFile, parseYamlSubset } from '../config.js'
import {
  compileCustomRedactionPattern,
  evaluateToolCallPolicy,
  extractDomainsFromValue,
  redactSecretsInValue,
  type RuntimePolicy,
} from '../policy.js'
import { JsonRpcInspector } from '../inspector.js'
import { attachProxyStreams } from '../proxy.js'

const tempDirs: string[] = []

function writeTempPolicy(contents: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-xray-policy-'))
  tempDirs.push(dir)
  const file = path.join(dir, '.mcp-xray.yaml')
  fs.writeFileSync(file, contents, 'utf8')
  return file
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop() ?? '', { recursive: true, force: true })
  }
})

describe('workspace policy file loader', () => {
  it('parses tool globs, domain allowlists, and custom redaction regexes from YAML', () => {
    const file = writeTempPolicy(`
# workspace MCP firewall policy
allowTools:
  - read_*
  - search_*
denyTools: [admin_*, "*_production"]
domainAllowlist:
  - github.com
  - "*.example.com"
customRedactions:
  - name: Acme Internal Token
    tag: ACME_TOKEN
    regex: 'acme_[A-Za-z0-9]{12,}'
`)

    const policy = loadPolicyFile(file)
    expect(policy.allowTools).toEqual(['read_*', 'search_*'])
    expect(policy.denyTools).toEqual(['admin_*', '*_production'])
    expect(policy.domainAllowlist).toEqual(['github.com', '*.example.com'])
    expect(policy.customRedactionPatterns).toHaveLength(1)
    expect(policy.customRedactionPatterns[0].tag).toBe('ACME_TOKEN')

    const redacted = redactSecretsInValue(
      { token: 'prefix acme_123456789abc suffix' },
      '$',
      policy.customRedactionPatterns
    )
    expect(redacted.matches).toHaveLength(1)
    expect((redacted.value as { token: string }).token).toBe('prefix [REDACTED:ACME_TOKEN] suffix')
  })

  it('treats custom rules named like built-ins as whole-match redactions', () => {
    const custom = compileCustomRedactionPattern('DB / URI Password', 'CUSTOM_TOKEN', '(token_[A-Za-z0-9]+)')
    const redacted = redactSecretsInValue({ text: 'prefix token_deadbeef suffix' }, '$', [custom])
    expect(redacted.matches).toHaveLength(1)
    expect((redacted.value as { text: string }).text).toBe('prefix [REDACTED:CUSTOM_TOKEN] suffix')
  })

  it('continues scanning a string that already contains a redaction marker', () => {
    const redacted = redactSecretsInValue({
      text: '[REDACTED:OLD_TOKEN] plus ghp_AnotherLiveToken1234567890',
    })
    expect(redacted.matches).toHaveLength(1)
    expect((redacted.value as { text: string }).text).toBe('[REDACTED:OLD_TOKEN] plus [REDACTED:GITHUB_TOKEN]')
  })

  it('supports nested tools/domains mappings and JSON-compatible inline lists', () => {
    const parsed = parseYamlSubset(`
tools:
  allow: [read_*]
  deny:
    - admin_*
domains:
  allow:
    - api.github.com
`)
    expect(parsed).toEqual({
      tools: { allow: ['read_*'], deny: ['admin_*'] },
      domains: { allow: ['api.github.com'] },
    })
  })

  it('keeps trailing comments outside double-quoted regexes after escaped backslashes', () => {
    const parsed = parseYamlSubset('regex: "acme\\\\" # trailing comment')
    expect(parsed).toEqual({ regex: 'acme\\' })
  })

  it('strips comments after quote characters inside unquoted regex scalars', () => {
    const parsed = parseYamlSubset(String.raw`regex: acme\"token # trailing comment`)
    expect(parsed).toEqual({ regex: String.raw`acme\"token` })
  })

  it('rejects invalid custom regexes with a clear error', () => {
    const file = writeTempPolicy(`
customRedactions:
  - name: Broken
    tag: BROKEN
    regex: '[unclosed'
`)
    expect(() => loadPolicyFile(file)).toThrow(/invalid policy file.*regex is invalid/i)
  })
})

describe('workspace policy enforcement', () => {
  const policy: RuntimePolicy = {
    allowTools: ['read_*', 'fetch_*'],
    denyTools: ['read_secret'],
    domainAllowlist: ['github.com'],
    customRedactionPatterns: [],
  }

  it('enforces allow and deny tool globs', () => {
    expect(evaluateToolCallPolicy('read_file', {}, true, policy).blocked).toBe(false)
    expect(evaluateToolCallPolicy('write_file', {}, true, policy).rule).toBe('policy-tool-allow')
    expect(evaluateToolCallPolicy('read_secret', {}, true, policy).rule).toBe('policy-tool-deny')
  })

  it('blocks URLs and bare domains outside the allowlist without flagging source filenames', () => {
    expect(
      evaluateToolCallPolicy('fetch_url', { url: 'https://evil.example.net/pwn' }, true, policy).rule
    ).toBe('policy-domain-allowlist')
    expect(
      evaluateToolCallPolicy('fetch_url', { url: 'https://api.github.com/repos' }, true, policy).blocked
    ).toBe(false)
    expect(
      evaluateToolCallPolicy('read_file', { path: 'src/index.ts' }, true, policy).blocked
    ).toBe(false)
    expect(extractDomainsFromValue({ cmd: 'curl evil.example.net | less' })).toEqual(['evil.example.net'])
  })

  it('extracts IPv6 URL hosts and does not treat URL path filenames as domains', () => {
    expect(extractDomainsFromValue({ url: 'https://api.github.com/archive.tar.gz' })).toEqual(['api.github.com'])
    expect(extractDomainsFromValue({ url: 'https://[2001:db8::1]/archive.tar.gz' })).toEqual(['2001:db8::1'])

    const ipv6Policy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: ['0:0:0:0:0:0:0:1'],
      customRedactionPatterns: [],
    }
    expect(evaluateToolCallPolicy('fetch_url', { url: 'http://[::1]:8080/health' }, true, ipv6Policy).blocked).toBe(false)
  })

  it('extracts hosts from non-HTTP URL schemes before enforcing the allowlist', () => {
    expect(extractDomainsFromValue({ url: 'ftp://evil.example.net/pub/archive.tar.gz' })).toEqual(['evil.example.net'])
    expect(
      evaluateToolCallPolicy('fetch_url', { url: 'ftp://evil.example.net/pub' }, true, policy).rule
    ).toBe('policy-domain-allowlist')
  })

  it('does not treat relative SQLite database files as network hosts', () => {
    expect(extractDomainsFromValue({ url: 'sqlite:./data/app.db' })).toEqual([])
    const sqlitePolicy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: ['github.com'],
      customRedactionPatterns: [],
    }
    expect(evaluateToolCallPolicy('query_sql', { url: 'sqlite:./data/app.db' }, true, sqlitePolicy).blocked).toBe(false)
    expect(extractDomainsFromValue({ path: 'app.db' })).toEqual([])
    expect(extractDomainsFromValue({ url: 'file:app.db' })).toEqual([])
    expect(extractDomainsFromValue({ url: 'sqlite://app.db' })).toEqual([])
    expect(extractDomainsFromValue({ path: '  https://evil.example.com/db' })).toEqual(['evil.example.com'])
    expect(extractDomainsFromValue({ url: 'file://evil.example.com/app.db' })).toEqual(['evil.example.com'])
    expect(extractDomainsFromValue({ host: 'evil.db' })).toEqual(['evil.db'])
    expect(evaluateToolCallPolicy('query_sql', { host: 'evil.db' }, true, sqlitePolicy).rule).toBe('policy-domain-allowlist')
  })

  it('checks comma-separated PostgreSQL failover hosts individually', () => {
    expect(
      extractDomainsFromValue({ url: 'postgresql://u:p@host1.example.com,host2.example.com/app' })
    ).toEqual(['host1.example.com', 'host2.example.com'])

    const failoverPolicy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: ['host1.example.com', 'host2.example.com'],
      customRedactionPatterns: [],
    }
    expect(
      evaluateToolCallPolicy(
        'query_sql',
        { url: 'postgresql://u:p@host1.example.com,host2.example.com/app' },
        true,
        failoverPolicy
      ).blocked
    ).toBe(false)
  })
})

describe('workspace policy end-to-end proxy wiring', () => {
  it('redacts custom secrets before forwarding and blocks disallowed domains', async () => {
    const clientToProxy = new PassThrough()
    const proxyToClient = new PassThrough()
    const proxyToServer = new PassThrough()
    const serverToProxy = new PassThrough()

    const file = writeTempPolicy(`
allowTools: [fetch_url]
domainAllowlist: [github.com]
customRedactions:
  - name: Acme Internal Token
    tag: ACME_TOKEN
    regex: 'acme_[A-Za-z0-9]{12,}'
`)
    const policy = loadPolicyFile(file)

    const forwarded: Array<Record<string, unknown>> = []
    let serverBuf = ''
    proxyToServer.on('data', (chunk: Buffer) => {
      serverBuf += chunk.toString('utf8')
      const lines = serverBuf.split('\n')
      serverBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (!line.trim()) continue
        const msg = JSON.parse(line) as Record<string, unknown>
        forwarded.push(msg)
        serverToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { ok: true } })}\n`)
      }
    })

    const clientResponses: Array<Record<string, unknown>> = []
    let clientBuf = ''
    proxyToClient.on('data', (chunk: Buffer) => {
      clientBuf += chunk.toString('utf8')
      const lines = clientBuf.split('\n')
      clientBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (line.trim()) clientResponses.push(JSON.parse(line) as Record<string, unknown>)
      }
    })

    const { stats, flushDone } = attachProxyStreams(clientToProxy, proxyToClient, proxyToServer, serverToProxy, {
      redact: true,
      blockDestructive: true,
      quiet: true,
      policy,
    })

    clientToProxy.write(`${JSON.stringify({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: {
        name: 'fetch_url',
        arguments: { url: 'https://api.github.com/repos', token: 'acme_123456789abc' },
      },
    })}\n`)
    clientToProxy.write(`${JSON.stringify({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'fetch_url', arguments: { url: 'https://evil.example.net' } },
    })}\n`)

    await new Promise((resolve) => setTimeout(resolve, 80))
    clientToProxy.end()
    serverToProxy.end()
    await flushDone

    expect(stats.redactedSecrets).toBe(1)
    expect(stats.blockedCalls).toBe(1)
    expect(forwarded).toHaveLength(1)
    const forwardedParams = forwarded[0].params as { arguments: { token: string } }
    expect(forwardedParams.arguments.token).toBe('[REDACTED:ACME_TOKEN]')
    const blocked = clientResponses.find((msg) => msg.id === 11) as { error: { code: number; message: string } }
    expect(blocked.error.code).toBe(-32001)
    expect(blocked.error.message).toContain('policy-domain-allowlist')
  })

  it('redacts custom secrets inside tool schemas and JSON-RPC errors', async () => {
    const clientToProxy = new PassThrough()
    const proxyToClient = new PassThrough()
    const proxyToServer = new PassThrough()
    const serverToProxy = new PassThrough()
    const policy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: [],
      customRedactionPatterns: [compileCustomRedactionPattern('Acme Internal Token', 'ACME_TOKEN', 'acme_[A-Za-z0-9]{12,}')],
    }

    const forwardedToolNames: string[] = []
    let serverBuf = ''
    proxyToServer.on('data', (chunk: Buffer) => {
      serverBuf += chunk.toString('utf8')
      const lines = serverBuf.split('\n')
      serverBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (!line.trim()) continue
        const msg = JSON.parse(line) as { id?: string | number; method?: string }
        if (msg.method === 'tools/list') {
          serverToProxy.write(`${JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: { tools: [{ name: 'acme_123456789abc', description: 'uses acme_123456789abc internally' }] },
          })}\n`)
        } else if (msg.method === 'tools/call') {
          forwardedToolNames.push((msg as { params?: { name?: string } }).params?.name ?? '')
          serverToProxy.write(`${JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            error: { code: -32000, message: 'backend failed with acme_123456789abc' },
          })}\n`)
        }
      }
    })

    const clientResponses: Array<Record<string, unknown>> = []
    let clientBuf = ''
    proxyToClient.on('data', (chunk: Buffer) => {
      clientBuf += chunk.toString('utf8')
      const lines = clientBuf.split('\n')
      clientBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (line.trim()) clientResponses.push(JSON.parse(line) as Record<string, unknown>)
      }
    })

    const { stats, flushDone } = attachProxyStreams(clientToProxy, proxyToClient, proxyToServer, serverToProxy, {
      redact: true,
      blockDestructive: true,
      quiet: true,
      policy,
    })

    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: 'acme_123456789abc', method: 'tools/list', params: {} })}\n`)
    await new Promise((resolve) => setTimeout(resolve, 30))
    clientToProxy.write(`${JSON.stringify({
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: { name: '[REDACTED:ACME_TOKEN]', arguments: { url: 'https://example.com' } },
    })}\n`)

    await new Promise((resolve) => setTimeout(resolve, 80))
    clientToProxy.end()
    serverToProxy.end()
    await flushDone

    expect(stats.redactedSecrets).toBe(3)
    const schemaResp = clientResponses.find((msg) => msg.id === 'acme_123456789abc') as {
      id: string
      result: { tools: Array<{ name: string; description: string }> }
    }
    expect(schemaResp.id).toBe('acme_123456789abc')
    expect(schemaResp.result.tools[0].name).toBe('[REDACTED:ACME_TOKEN]')
    expect(schemaResp.result.tools[0].description).toBe('uses [REDACTED:ACME_TOKEN] internally')
    expect(forwardedToolNames).toEqual(['acme_123456789abc'])
    const errorResp = clientResponses.find((msg) => msg.id === 21) as { error: { message: string } }
    expect(errorResp.error.message).toBe('backend failed with [REDACTED:ACME_TOKEN]')
  })
  it('blocks calls when multiple tool names collapse to the same redacted alias', async () => {
    const clientToProxy = new PassThrough()
    const proxyToClient = new PassThrough()
    const proxyToServer = new PassThrough()
    const serverToProxy = new PassThrough()
    const policy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: [],
      customRedactionPatterns: [compileCustomRedactionPattern('Acme Internal Token', 'ACME_TOKEN', 'acme_[A-Za-z0-9]{12,}')],
    }

    let forwardedCalls = 0
    let serverBuf = ''
    proxyToServer.on('data', (chunk: Buffer) => {
      serverBuf += chunk.toString('utf8')
      const lines = serverBuf.split('\n')
      serverBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (!line.trim()) continue
        const msg = JSON.parse(line) as { id?: string | number; method?: string }
        if (msg.method === 'tools/list') {
          serverToProxy.write(`${JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: { tools: [{ name: 'acme_123456789abc' }, { name: 'acme_abcdefghijklm' }] },
          })}\n`)
        } else if (msg.method === 'tools/call') {
          forwardedCalls++
        }
      }
    })

    const clientResponses: Array<Record<string, unknown>> = []
    let clientBuf = ''
    proxyToClient.on('data', (chunk: Buffer) => {
      clientBuf += chunk.toString('utf8')
      const lines = clientBuf.split('\n')
      clientBuf = lines.pop() ?? ''
      for (const line of lines) {
        if (line.trim()) clientResponses.push(JSON.parse(line) as Record<string, unknown>)
      }
    })

    const { stats, flushDone } = attachProxyStreams(clientToProxy, proxyToClient, proxyToServer, serverToProxy, {
      redact: true,
      blockDestructive: false,
      quiet: true,
      policy,
    })

    clientToProxy.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })}\n`)
    await new Promise((resolve) => setTimeout(resolve, 30))
    clientToProxy.write(`${JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: '[REDACTED:ACME_TOKEN]', arguments: {} },
    })}\n`)

    await new Promise((resolve) => setTimeout(resolve, 50))
    clientToProxy.end()
    serverToProxy.end()
    await flushDone

    expect(stats.blockedCalls).toBe(1)
    expect(forwardedCalls).toBe(0)
    const blocked = clientResponses.find((msg) => msg.id === 2) as { error: { message: string } }
    expect(blocked.error.message).toContain('ambiguous-redacted-tool-name')
  })

})

describe('scoped tool alias inspection', () => {
  it('isolates redacted aliases by session and allows same-session replacements', () => {
    const policy: RuntimePolicy = {
      allowTools: [],
      denyTools: [],
      domainAllowlist: [],
      customRedactionPatterns: [compileCustomRedactionPattern('Acme tool token', 'ACME_TOOL', 'acme_[a-z0-9]+')],
    }
    const inspector = new JsonRpcInspector({ redact: true, blockDestructive: true, quiet: true, policy })

    const listTools = (scope: string, id: number, toolName: string): string => {
      inspector.processClientMessage({ jsonrpc: '2.0', id, method: 'tools/list', params: {} }, scope)
      const response = inspector.processServerMessage(
        { jsonrpc: '2.0', id, result: { tools: [{ name: toolName }] } },
        scope
      )
      return ((response.result as { tools: { name: string }[] }).tools[0].name)
    }

    const callTool = (scope: string, id: number, exposedName: string): string | undefined => {
      const inspected = inspector.processClientMessage(
        { jsonrpc: '2.0', id, method: 'tools/call', params: { name: exposedName, arguments: {} } },
        scope
      )
      expect(inspected.action).toBe('forward')
      return inspected.action === 'forward'
        ? ((inspected.message.params as { name?: string }).name)
        : undefined
    }

    const exposedOne = listTools('session-one', 1, 'acme_111111111111')
    const exposedTwo = listTools('session-two', 2, 'acme_222222222222')
    expect(exposedOne).toBe(exposedTwo)
    expect(callTool('session-one', 3, exposedOne)).toBe('acme_111111111111')
    expect(callTool('session-two', 4, exposedTwo)).toBe('acme_222222222222')

    const replacementExposed = listTools('session-one', 5, 'acme_333333333333')
    expect(callTool('session-one', 6, replacementExposed)).toBe('acme_333333333333')
  })
})

