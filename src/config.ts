import fs from 'node:fs'
import { compileCustomRedactionPattern, type RuntimePolicy, type SecretPattern } from './policy.js'

interface YamlToken {
  indent: number
  text: string
  line: number
}

function isEscapedByBackslashes(line: string, index: number): boolean {
  let slashes = 0
  for (let i = index - 1; i >= 0 && line[i] === '\\'; i--) slashes++
  return slashes % 2 === 1
}

function canOpenYamlQuote(line: string, index: number): boolean {
  let j = index - 1
  while (j >= 0 && (line[j] === ' ' || line[j] === '\t')) j--
  if (j < 0) return true
  return line[j] === ':' || line[j] === '-' || line[j] === '[' || line[j] === ','
}

function stripYamlComment(line: string): string {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    const prev = i > 0 ? line[i - 1] : ''

    if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i++
        } else {
          inSingle = false
        }
      }
      continue
    }

    if (inDouble) {
      if (ch === '"' && !isEscapedByBackslashes(line, i)) inDouble = false
      continue
    }

    if (ch === "'" && canOpenYamlQuote(line, i)) inSingle = true
    else if (ch === '"' && canOpenYamlQuote(line, i)) inDouble = true
    else if (ch === '#' && (i === 0 || /\s/.test(prev))) {
      return line.slice(0, i)
    }
  }
  return line
}

function splitInlineList(inner: string, line: number): string[] {
  const parts: string[] = []
  let current = ''
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]
    const prev = i > 0 ? inner[i - 1] : ''
    if (ch === "'" && !inDouble) inSingle = !inSingle
    else if (ch === '"' && !inSingle && prev !== '\\') inDouble = !inDouble

    if (ch === ',' && !inSingle && !inDouble) {
      parts.push(current.trim())
      current = ''
    } else {
      current += ch
    }
  }
  if (inSingle || inDouble) throw new Error(`line ${line}: unterminated quote in inline list`)
  parts.push(current.trim())
  return parts.filter((part) => part.length > 0)
}

function parseScalar(raw: string, line: number): unknown {
  const value = raw.trim()
  if (value === '') return ''
  if (value.startsWith('[')) {
    if (!value.endsWith(']')) throw new Error(`line ${line}: unterminated inline list`)
    return splitInlineList(value.slice(1, -1), line).map((item) => parseScalar(item, line))
  }
  if (value.startsWith('"')) {
    if (!value.endsWith('"')) throw new Error(`line ${line}: unterminated double-quoted scalar`)
    try {
      return JSON.parse(value) as unknown
    } catch (err) {
      throw new Error(`line ${line}: invalid double-quoted scalar: ${(err as Error).message}`)
    }
  }
  if (value.startsWith("'")) {
    if (!value.endsWith("'")) throw new Error(`line ${line}: unterminated single-quoted scalar`)
    return value.slice(1, -1).replace(/''/g, "'")
  }
  if (value === 'null' || value === '~') return null
  if (value === 'true') return true
  if (value === 'false') return false
  return value
}

function splitKeyValue(text: string): { key: string; rest: string } | undefined {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    const prev = i > 0 ? text[i - 1] : ''
    if (ch === "'" && !inDouble) inSingle = !inSingle
    else if (ch === '"' && !inSingle && prev !== '\\') inDouble = !inDouble
    else if (ch === ':' && !inSingle && !inDouble) {
      const key = text.slice(0, i).trim()
      if (!key) return undefined
      return { key, rest: text.slice(i + 1).trim() }
    }
  }
  return undefined
}

function tokenizeYaml(raw: string): YamlToken[] {
  const tokens: YamlToken[] = []
  const lines = raw.split(/\r?\n/)
  for (let i = 0; i < lines.length; i++) {
    const withoutComment = stripYamlComment(lines[i]).replace(/\s+$/, '')
    if (!withoutComment.trim() || withoutComment.trim() === '---') continue
    if (withoutComment.includes('\t')) throw new Error(`line ${i + 1}: tabs are not supported for YAML indentation`)
    const indent = withoutComment.match(/^ */)?.[0].length ?? 0
    tokens.push({ indent, text: withoutComment.trim(), line: i + 1 })
  }
  return tokens
}

function parseBlock(tokens: YamlToken[], start: number, indent: number): [unknown, number] {
  if (start >= tokens.length || tokens[start].indent < indent) return [null, start]
  if (tokens[start].indent !== indent) {
    throw new Error(`line ${tokens[start].line}: inconsistent indentation`)
  }
  if (tokens[start].text.startsWith('-')) return parseSequence(tokens, start, indent)
  return parseMapping(tokens, start, indent)
}

function parseMapping(tokens: YamlToken[], start: number, indent: number): [Record<string, unknown>, number] {
  const out: Record<string, unknown> = {}
  let idx = start

  while (idx < tokens.length) {
    const token = tokens[idx]
    if (token.indent < indent) break
    if (token.indent > indent) throw new Error(`line ${token.line}: unexpected nested mapping indentation`)
    if (token.text.startsWith('-')) break

    const pair = splitKeyValue(token.text)
    if (!pair) throw new Error(`line ${token.line}: expected "key: value" mapping entry`)
    idx++

    if (pair.rest) {
      out[pair.key] = parseScalar(pair.rest, token.line)
      continue
    }

    if (idx < tokens.length && tokens[idx].indent > indent) {
      const [nested, nextIdx] = parseBlock(tokens, idx, tokens[idx].indent)
      out[pair.key] = nested
      idx = nextIdx
    } else {
      out[pair.key] = null
    }
  }

  return [out, idx]
}

function parseSequence(tokens: YamlToken[], start: number, indent: number): [unknown[], number] {
  const out: unknown[] = []
  let idx = start

  while (idx < tokens.length) {
    const token = tokens[idx]
    if (token.indent < indent) break
    if (token.indent > indent) throw new Error(`line ${token.line}: unexpected nested sequence indentation`)
    if (!token.text.startsWith('-')) break

    const rest = token.text.slice(1).trim()
    idx++

    if (!rest) {
      if (idx < tokens.length && tokens[idx].indent > indent) {
        const [nested, nextIdx] = parseBlock(tokens, idx, tokens[idx].indent)
        out.push(nested)
        idx = nextIdx
      } else {
        out.push(null)
      }
      continue
    }

    const inlinePair = splitKeyValue(rest)
    if (inlinePair) {
      const obj: Record<string, unknown> = {}
      obj[inlinePair.key] = inlinePair.rest ? parseScalar(inlinePair.rest, token.line) : null

      if (idx < tokens.length && tokens[idx].indent > indent) {
        const [continuation, nextIdx] = parseBlock(tokens, idx, tokens[idx].indent)
        if (!continuation || typeof continuation !== 'object' || Array.isArray(continuation)) {
          throw new Error(`line ${tokens[idx].line}: expected mapping continuation for sequence object`)
        }
        Object.assign(obj, continuation)
        idx = nextIdx
      }
      out.push(obj)
      continue
    }

    out.push(parseScalar(rest, token.line))
  }

  return [out, idx]
}

export function parseYamlSubset(raw: string): unknown {
  const tokens = tokenizeYaml(raw)
  if (tokens.length === 0) return {}
  const [value, idx] = parseBlock(tokens, 0, tokens[0].indent)
  if (idx !== tokens.length) {
    throw new Error(`line ${tokens[idx].line}: could not parse remaining YAML content`)
  }
  return value
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function asStringList(value: unknown, key: string): string[] {
  if (value === undefined || value === null) return []
  const arr = Array.isArray(value) ? value : [value]
  const out: string[] = []
  for (const item of arr) {
    if (typeof item !== 'string' || !item.trim()) {
      throw new Error(`${key} entries must be non-empty strings`)
    }
    out.push(item.trim())
  }
  return out
}

function unique(values: string[]): string[] {
  return [...new Set(values)]
}

function assertKnownKeys(obj: Record<string, unknown>, allowed: string[], where: string) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new Error(`${where}.${key} is not a supported policy key`)
    }
  }
}

export function runtimePolicyFromConfig(config: unknown, source?: string): RuntimePolicy {
  if (!isPlainObject(config)) throw new Error('policy root must be a mapping')
  assertKnownKeys(
    config,
    ['allowTools', 'denyTools', 'domainAllowlist', 'allowedDomains', 'customRedactions', 'redactions', 'tools', 'domains'],
    'policy'
  )

  let toolAllow: string[] = []
  let toolDeny: string[] = []
  if (config.tools !== undefined) {
    if (!isPlainObject(config.tools)) throw new Error('policy.tools must be a mapping')
    assertKnownKeys(config.tools, ['allow', 'deny'], 'policy.tools')
    toolAllow = asStringList(config.tools.allow, 'policy.tools.allow')
    toolDeny = asStringList(config.tools.deny, 'policy.tools.deny')
  }

  let domainAllow: string[] = []
  if (config.domains !== undefined) {
    if (!isPlainObject(config.domains)) throw new Error('policy.domains must be a mapping')
    assertKnownKeys(config.domains, ['allow', 'allowlist'], 'policy.domains')
    domainAllow = [
      ...asStringList(config.domains.allow, 'policy.domains.allow'),
      ...asStringList(config.domains.allowlist, 'policy.domains.allowlist'),
    ]
  }

  const customRedactionsRaw = config.customRedactions ?? config.redactions
  const customRedactionPatterns: SecretPattern[] = []
  if (customRedactionsRaw !== undefined) {
    if (!Array.isArray(customRedactionsRaw)) throw new Error('policy.customRedactions must be a list')
    for (const [idx, entry] of customRedactionsRaw.entries()) {
      const where = `policy.customRedactions[${idx}]`
      if (!isPlainObject(entry)) throw new Error(`${where} must be a mapping`)
      assertKnownKeys(entry, ['name', 'tag', 'regex', 'pattern', 'flags'], where)
      if (typeof entry.name !== 'string' || !entry.name.trim()) throw new Error(`${where}.name must be a non-empty string`)
      if (typeof entry.tag !== 'string' || !/^[A-Za-z0-9_-]{2,48}$/.test(entry.tag)) {
        throw new Error(`${where}.tag must use only letters, numbers, "_" or "-"`)
      }
      const regexValue = entry.regex ?? entry.pattern
      if (typeof regexValue !== 'string' || !regexValue) throw new Error(`${where}.regex must be a non-empty string`)
      if (entry.flags !== undefined && typeof entry.flags !== 'string') throw new Error(`${where}.flags must be a string`)
      try {
        customRedactionPatterns.push(
          compileCustomRedactionPattern(entry.name, entry.tag, regexValue, (entry.flags as string | undefined) ?? '')
        )
      } catch (err) {
        throw new Error(`${where}.regex is invalid: ${(err as Error).message}`)
      }
    }
  }

  return {
    allowTools: unique([...asStringList(config.allowTools, 'policy.allowTools'), ...toolAllow]),
    denyTools: unique([...asStringList(config.denyTools, 'policy.denyTools'), ...toolDeny]),
    domainAllowlist: unique([
      ...asStringList(config.domainAllowlist, 'policy.domainAllowlist'),
      ...asStringList(config.allowedDomains, 'policy.allowedDomains'),
      ...domainAllow,
    ]),
    customRedactionPatterns,
    source,
  }
}

export function loadPolicyFile(file: string): RuntimePolicy {
  let raw: string
  try {
    raw = fs.readFileSync(file, 'utf8')
  } catch (err) {
    throw new Error(`cannot read policy file: ${(err as Error).message}`)
  }

  try {
    const parsed = file.endsWith('.json') ? (JSON.parse(raw) as unknown) : parseYamlSubset(raw)
    return runtimePolicyFromConfig(parsed, file)
  } catch (err) {
    throw new Error(`invalid policy file ${file}: ${(err as Error).message}`)
  }
}
