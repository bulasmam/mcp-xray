export interface SecretMatch {
  rule: string
  preview: string
  path: string
}

export interface BlockDecision {
  blocked: boolean
  rule?: string
  reason?: string
  matched?: string
}

export interface SecretPattern {
  rule: string
  tag: string
  regex: RegExp
  replacement?: 'whole' | 'bearer' | 'uri-password'
}

export interface RuntimePolicy {
  allowTools: string[]
  denyTools: string[]
  domainAllowlist: string[]
  customRedactionPatterns: SecretPattern[]
  source?: string
}

const SECRET_PATTERNS: SecretPattern[] = [
  { rule: 'Anthropic Key', tag: 'ANTHROPIC_KEY', regex: /\bsk-ant-[A-Za-z0-9_-]{12,}/g },
  { rule: 'OpenAI / Gateway Key', tag: 'API_KEY', regex: /\bsk-[A-Za-z0-9_-]{16,}/g },
  { rule: 'GitHub PAT', tag: 'GITHUB_TOKEN', regex: /\bgithub_pat_[A-Za-z0-9_]{16,}/g },
  { rule: 'GitHub Token', tag: 'GITHUB_TOKEN', regex: /\bgh[pousr]_[A-Za-z0-9_]{12,}/g },
  { rule: 'Google API Key', tag: 'GOOGLE_KEY', regex: /\bAIza[0-9A-Za-z_-]{20,}/g },
  { rule: 'AWS Access Key', tag: 'AWS_ACCESS_KEY', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  {
    rule: 'Private Key PEM',
    tag: 'PRIVATE_KEY',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  { rule: 'Bearer Token', tag: 'BEARER_TOKEN', regex: /Bearer\s+[A-Za-z0-9._-]{14,}/gi, replacement: 'bearer' },
  { rule: 'DB / URI Password', tag: 'URI_PASSWORD', regex: /:\/\/([^:\s/@]+):([^@\s/]+)@/g, replacement: 'uri-password' },
]

export function compileCustomRedactionPattern(
  rule: string,
  tag: string,
  pattern: string,
  flags = ''
): SecretPattern {
  const uniqueFlags = [...new Set(`${flags}g`.split(''))].join('')
  return {
    rule,
    tag,
    regex: new RegExp(pattern, uniqueFlags),
  }
}

function maskPreview(val: string): string {
  if (val.length <= 10) return '***'
  return `${val.slice(0, 6)}...${val.slice(-4)}`
}

/**
 * Recursively scans JSON payloads for leaked credentials and replaces matched
 * secret substrings cleanly with `[REDACTED:<TAG>]`.
 */
export function redactSecretsInValue(
  value: unknown,
  path = '$',
  customPatterns: SecretPattern[] = [],
  shouldSkipPath?: (path: string, key?: string) => boolean
): { value: unknown; matches: SecretMatch[] } {
  const matches: SecretMatch[] = []
  const patterns = [...customPatterns, ...SECRET_PATTERNS]

  const walk = (node: unknown, curPath: string): unknown => {
    if (typeof node === 'string') {
      let next = node

      for (const pat of patterns) {
        pat.regex.lastIndex = 0
        if (pat.replacement === 'uri-password') {
          next = next.replace(pat.regex, (full, user: string, pass: string) => {
            if (pass.startsWith('${') || pass.startsWith('[REDACTED:')) return full
            matches.push({ rule: pat.rule, preview: maskPreview(pass), path: curPath })
            return `://${user}:[REDACTED:${pat.tag}]@`
          })
        } else if (pat.replacement === 'bearer') {
          next = next.replace(pat.regex, (full) => {
            if (full.includes('${') || full.includes('[REDACTED:')) return full
            matches.push({ rule: pat.rule, preview: maskPreview(full), path: curPath })
            return `Bearer [REDACTED:${pat.tag}]`
          })
        } else {
          next = next.replace(pat.regex, (full) => {
            matches.push({ rule: pat.rule, preview: maskPreview(full), path: curPath })
            return `[REDACTED:${pat.tag}]`
          })
        }
      }

      return next
    }

    if (Array.isArray(node)) {
      return node.map((item, idx) => walk(item, `${curPath}[${idx}]`))
    }

    if (node && typeof node === 'object') {
      const out: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const childPath = `${curPath}.${k}`
        out[k] = shouldSkipPath?.(childPath, k) ? v : walk(v, childPath)
      }
      return out
    }

    return node
  }

  return { value: walk(value, path), matches }
}

interface DestructiveRule {
  rule: string
  reason: string
  regex: RegExp
}

const DESTRUCTIVE_RULES: DestructiveRule[] = [
  {
    rule: 'destructive-rm',
    reason: 'Recursive force deletion (`rm -rf` on root/system/home paths)',
    regex: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\*|\.\.)|\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(?:\/|~|\*|\.\.)/i,
  },
  {
    rule: 'pipe-to-shell',
    reason: 'Remote script piped directly into shell (`curl/wget | sh/bash`)',
    regex: /\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b/i,
  },
  {
    rule: 'disk-format',
    reason: 'Low-level filesystem/device overwrite (`mkfs` / `dd if=`)',
    regex: /\b(?:mkfs(?:\.[a-z0-9]+)?|dd\s+if=)\b/i,
  },
  {
    rule: 'fork-bomb',
    reason: 'Shell fork bomb pattern',
    regex: /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/,
  },
  {
    rule: 'destructive-sql',
    reason: 'Destructive SQL statement (`DROP TABLE/DATABASE` or `TRUNCATE TABLE`)',
    regex: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b/i,
  },
  {
    rule: 'sensitive-ssh-aws-file',
    reason: 'Direct access to SSH private key, AWS credentials, /etc/shadow, or .env.production',
    regex: /(?:~\/\.ssh\/id_(?:rsa|ed25519)|\.aws\/credentials|\/etc\/shadow|\B\.env\.production\b|\B\.env\.local\b)/i,
  },
]

function escapeRegExpLiteral(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function matchesGlob(value: string, pattern: string): boolean {
  let source = ''
  for (const ch of pattern) {
    if (ch === '*') source += '.*'
    else if (ch === '?') source += '.'
    else source += escapeRegExpLiteral(ch)
  }
  return new RegExp(`^${source}$`, 'i').test(value)
}

function normalizeHostname(host: string): string {
  let normalized = host.trim().toLowerCase().replace(/\.$/, '')
  if (normalized.startsWith('[') && normalized.endsWith(']') && normalized.includes(':')) {
    normalized = normalized.slice(1, -1)
  }
  if (normalized.includes(':')) {
    try {
      const canonical = new URL(`http://[${normalized}]`).hostname
      return canonical.startsWith('[') && canonical.endsWith(']') ? canonical.slice(1, -1) : canonical
    } catch {
      return normalized
    }
  }
  return normalized
}

export function matchesAllowedDomain(host: string, pattern: string): boolean {
  const normalizedHost = normalizeHostname(host)
  const normalizedPattern = normalizeHostname(pattern)
  if (!normalizedHost || !normalizedPattern) return false
  if (normalizedPattern === '*') return true

  const withoutWildcard = normalizedPattern.startsWith('*.')
    ? normalizedPattern.slice(2)
    : normalizedPattern
  if (
    normalizedPattern.startsWith('*.') &&
    (normalizedHost === withoutWildcard || normalizedHost.endsWith(`.${withoutWildcard}`))
  ) {
    return true
  }
  if (normalizedHost === withoutWildcard || normalizedHost.endsWith(`.${withoutWildcard}`)) {
    return true
  }
  return matchesGlob(normalizedHost, normalizedPattern)
}

const COMMON_FILE_EXTENSIONS = new Set([
  '7z', 'bz2', 'c', 'cc', 'cpp', 'css', 'csv', 'gz', 'go', 'h', 'hpp', 'html', 'java', 'js',
  'jsx', 'json', 'jsonl', 'lock', 'log', 'md', 'mjs', 'pdf', 'png', 'py', 'rar', 'rs', 'sh',
  'svg', 'tar', 'tgz', 'toml', 'ts', 'tsx', 'txt', 'xml', 'xz', 'yaml', 'yml', 'zip',
])

function hostsFromUrl(rawUrl: string): string[] {
  try {
    const parsed = new URL(rawUrl)
    if (parsed.protocol === 'sqlite:' || parsed.protocol === 'sqlite3:') return []
    const hostname = parsed.hostname
    if (!hostname) return []
    return hostname
      .split(',')
      .map((host) => normalizeHostname(host))
      .filter((host) => host.length > 0)
  } catch {
    return []
  }
}

function hostFromBareToken(token: string): string | undefined {
  let clean = token.trim().replace(/^[\s"'`(]+|[\s"'`),;]+$/, '')
  if (!clean) return undefined
  clean = clean.replace(/^https?:\/\//i, '')
  const hostPort = clean.split(/[/?#]/)[0].split('@').pop() ?? ''
  const host = hostPort.includes(':') ? hostPort.slice(0, hostPort.lastIndexOf(':')) : hostPort
  const normalized = normalizeHostname(host)
  if (!/^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(normalized)) return undefined
  const tld = normalized.split('.').pop() ?? ''
  if (COMMON_FILE_EXTENSIONS.has(tld)) return undefined
  return normalized
}

function extractHostsFromString(text: string, out: Set<string>) {
  const fullUrlRe = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)]+/gi
  for (const match of text.matchAll(fullUrlRe)) {
    for (const host of hostsFromUrl(match[0])) {
      out.add(host)
    }
  }

  const withoutUrls = text.replace(fullUrlRe, (match) => ' '.repeat(match.length))
  const localFileUrlRe = /\b(?:file|sqlite|sqlite3):(?!\/\/)[^\s"'<>)]+/gi
  const scanText = withoutUrls.replace(localFileUrlRe, (match) => ' '.repeat(match.length))

  const wholeStringHost = hostFromBareToken(scanText)
  if (wholeStringHost) out.add(wholeStringHost)
  for (const match of scanText.matchAll(/\b(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}(?::\d{1,5})?\b/gi)) {
    const idx = match.index ?? 0
    if (scanText[idx - 1] === '@' || scanText[idx - 1] === '/' || scanText[idx - 1] === '\\') continue
    const host = hostFromBareToken(match[0])
    if (host) out.add(host)
  }
}

const LOCAL_FILE_ARGUMENT_KEYS = new Set(['path', 'filepath', 'file', 'filename', 'database', 'db', 'dbpath', 'sqlite', 'sqlitepath'])

function isLocalFileArgument(key: string | undefined, value: string): boolean {
  if (!key || !LOCAL_FILE_ARGUMENT_KEYS.has(key.toLowerCase())) return false
  const trimmed = value.trim()
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed)) return false
  return trimmed.startsWith('/') || trimmed.startsWith('.') || trimmed.startsWith('~') || /[\\/]/.test(trimmed) || /\.(?:db|sqlite3?)$/i.test(trimmed)
}

export function extractDomainsFromValue(value: unknown): string[] {
  const out = new Set<string>()

  const walk = (node: unknown, key?: string) => {
    if (typeof node === 'string') {
      if (!isLocalFileArgument(key, node)) {
        extractHostsFromString(node, out)
      }
      return
    }
    if (Array.isArray(node)) {
      for (const item of node) walk(item, key)
      return
    }
    if (node && typeof node === 'object') {
      for (const [childKey, child] of Object.entries(node as Record<string, unknown>)) {
        walk(child, childKey)
      }
    }
  }

  walk(value)
  return [...out]
}

/**
 * Evaluates an outgoing `tools/call` invocation against optional workspace policy,
 * domain allowlists, and destructive shell/SQL/credential rules.
 */
export function evaluateToolCallPolicy(
  toolName: string,
  args: unknown,
  blockDestructive: boolean,
  policy?: RuntimePolicy
): BlockDecision {
  if (policy) {
    const deniedBy = policy.denyTools.find((pattern) => matchesGlob(toolName, pattern))
    if (deniedBy) {
      return {
        blocked: true,
        rule: 'policy-tool-deny',
        reason: `Tool matches denyTools pattern "${deniedBy}"`,
        matched: toolName,
      }
    }

    if (
      policy.allowTools.length > 0 &&
      !policy.allowTools.some((pattern) => matchesGlob(toolName, pattern))
    ) {
      return {
        blocked: true,
        rule: 'policy-tool-allow',
        reason: 'Tool is not covered by any allowTools glob',
        matched: toolName,
      }
    }

    if (policy.domainAllowlist.length > 0) {
      const domains = extractDomainsFromValue(args)
      const disallowed = domains.find(
        (host) => !policy.domainAllowlist.some((pattern) => matchesAllowedDomain(host, pattern))
      )
      if (disallowed) {
        return {
          blocked: true,
          rule: 'policy-domain-allowlist',
          reason: 'URL/domain is not covered by domainAllowlist',
          matched: disallowed,
        }
      }
    }
  }

  if (!blockDestructive) return { blocked: false }
  const haystack = `${toolName}\n${typeof args === 'string' ? args : JSON.stringify(args ?? {})}`

  for (const r of DESTRUCTIVE_RULES) {
    const m = haystack.match(r.regex)
    if (m) {
      return {
        blocked: true,
        rule: r.rule,
        reason: r.reason,
        matched: m[0].slice(0, 80),
      }
    }
  }

  return { blocked: false }
}

/**
 * Fast zero-dependency token estimator (~3.7 chars per token + JSON structural punctuation).
 */
export function estimateTokens(text: string): number {
  const trimmed = text.trim()
  if (!trimmed) return 0
  const words = trimmed.split(/\s+/).length
  const charEst = Math.ceil(trimmed.length / 3.7)
  const symbolBonus = (trimmed.match(/[{}\[\]():;"'<>=/\\|]/g) ?? []).length * 0.22
  return Math.max(words, Math.round(charEst + symbolBonus))
}
