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

interface SecretPattern {
  rule: string
  tag: string
  regex: RegExp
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
  { rule: 'Bearer Token', tag: 'BEARER_TOKEN', regex: /Bearer\s+[A-Za-z0-9._-]{14,}/gi },
  { rule: 'DB / URI Password', tag: 'URI_PASSWORD', regex: /:\/\/([^:\s/@]+):([^@\s/]+)@/g },
]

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
  path = '$'
): { value: unknown; matches: SecretMatch[] } {
  const matches: SecretMatch[] = []

  const walk = (node: unknown, curPath: string): unknown => {
    if (typeof node === 'string') {
      if (node.includes('[REDACTED:')) return node
      let next = node

      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0
        if (pat.rule === 'DB / URI Password') {
          next = next.replace(pat.regex, (full, user: string, pass: string) => {
            if (pass.startsWith('${') || pass.startsWith('[REDACTED:')) return full
            matches.push({ rule: pat.rule, preview: maskPreview(pass), path: curPath })
            return `://${user}:[REDACTED:${pat.tag}]@`
          })
        } else if (pat.rule === 'Bearer Token') {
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
        out[k] = walk(v, `${curPath}.${k}`)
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

/**
 * Evaluates an outgoing `tools/call` invocation against destructive shell/SQL/credential rules.
 */
export function evaluateToolCallPolicy(
  toolName: string,
  args: unknown,
  blockDestructive: boolean
): BlockDecision {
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
