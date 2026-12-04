import { StringDecoder } from 'node:string_decoder'
import { Transform, type TransformCallback } from 'node:stream'

export type SsePayloadTransform = (payload: string, eventName?: string) => string

const MAX_EVENT_BUFFER_CHARS = 32 * 1024 * 1024

function fieldValue(line: string, field: string): string | undefined {
  if (!line.startsWith(`${field}:`)) return undefined
  const value = line.slice(field.length + 1)
  return value.startsWith(' ') ? value.slice(1) : value
}

function transformEvent(rawEvent: string, transformPayload: SsePayloadTransform): string {
  const newline = rawEvent.includes('\r\n') ? '\r\n' : '\n'
  const lines = rawEvent.split(/\r?\n/)
  const dataLines: string[] = []
  let eventName: string | undefined

  for (const line of lines) {
    const data = fieldValue(line, 'data')
    if (data !== undefined) dataLines.push(data)
    const event = fieldValue(line, 'event')
    if (event !== undefined) eventName = event
  }

  if (dataLines.length === 0) return rawEvent
  const originalPayload = dataLines.join('\n')
  const transformedPayload = transformPayload(originalPayload, eventName)
  if (transformedPayload === originalPayload) return rawEvent

  let wroteData = false
  const out: string[] = []
  for (const line of lines) {
    if (fieldValue(line, 'data') !== undefined) {
      if (!wroteData) {
        for (const dataLine of transformedPayload.split('\n')) {
          out.push(`data: ${dataLine}`)
        }
        wroteData = true
      }
      continue
    }
    out.push(line)
  }
  return out.join(newline)
}

/** Incrementally parses SSE wire chunks while preserving comments, ids, retries, and heartbeats. */
export class SseTransform extends Transform {
  private readonly decoder = new StringDecoder('utf8')
  private buffer = ''
  private streamStarted = false

  constructor(private readonly transformPayload: SsePayloadTransform) {
    super()
  }

  _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    try {
      this.buffer += this.decoder.write(chunk)
      if (!this.streamStarted && this.buffer.length > 0) {
        if (this.buffer.startsWith('\uFEFF')) this.buffer = this.buffer.slice(1)
        this.streamStarted = true
      }
      if (this.buffer.length > MAX_EVENT_BUFFER_CHARS) {
        throw new Error('SSE event exceeds maximum buffered size')
      }
      for (;;) {
        const match = /\r?\n\r?\n/.exec(this.buffer)
        if (!match) break
        const end = match.index + match[0].length
        const rawEvent = this.buffer.slice(0, end)
        this.buffer = this.buffer.slice(end)
        this.push(transformEvent(rawEvent, this.transformPayload))
      }
      callback()
    } catch (err) {
      callback(err as Error)
    }
  }

  _flush(callback: TransformCallback): void {
    try {
      this.buffer += this.decoder.end()
      if (this.buffer) {
        this.push(this.buffer)
        this.buffer = ''
      }
      callback()
    } catch (err) {
      callback(err as Error)
    }
  }
}
