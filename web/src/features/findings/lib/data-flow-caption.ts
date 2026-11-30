/**
 * Plain-words caption of one data flow step, built from its role and the
 * tool's token (no AI). Pure: returns the i18n key, the English fallback and
 * the params, so the component calls `t(key, fallback, params)`.
 */
import type { DataFlowLocationType } from '../types'

export interface CaptionText {
  key: string
  fallback: string
  params?: Record<string, string>
}

/** What a sink of the finding reaches, from its CWE id (e.g. "CWE-89"). */
export function sinkTarget(cwe?: string): CaptionText {
  const n = /(\d+)/.exec(cwe ?? '')?.[1]
  switch (n ? String(Number(n)) : '') {
    case '89':
      return { key: 'findings.dataFlow.target.sql', fallback: 'the database query' }
    case '78':
      return { key: 'findings.dataFlow.target.command', fallback: 'a system command' }
    case '79':
      return { key: 'findings.dataFlow.target.page', fallback: 'the page output' }
    case '22':
      return { key: 'findings.dataFlow.target.path', fallback: 'a file path' }
    case '918':
      return { key: 'findings.dataFlow.target.request', fallback: 'an outgoing request' }
    case '502':
      return { key: 'findings.dataFlow.target.deserialize', fallback: 'deserialization' }
    case '94':
    case '95':
      return { key: 'findings.dataFlow.target.eval', fallback: 'code evaluation' }
    default:
      return { key: 'findings.dataFlow.target.other', fallback: 'a sensitive call' }
  }
}

const MAX_TOKEN = 60

function cut(s: string): string {
  return s.length > MAX_TOKEN ? `${s.slice(0, MAX_TOKEN)}...` : s
}

/** The token to name in a caption: a short one-line snippet, else the label, else a cut snippet. */
export function stepToken(snippet?: string, label?: string): string {
  const s = (snippet ?? '').trim()
  const l = (label ?? '').trim()
  if (s && !s.includes('\n') && s.length <= 40) return s
  if (l) return cut(l)
  return cut(s.split('\n')[0].trim())
}

const WITH_TOKEN: Record<DataFlowLocationType, CaptionText> = {
  source: {
    key: 'findings.dataFlow.caption.source',
    fallback: 'Source: untrusted input {token} enters here',
  },
  intermediate: {
    key: 'findings.dataFlow.caption.intermediate',
    fallback: 'Propagation: the value flows into {token}',
  },
  sanitizer: {
    key: 'findings.dataFlow.caption.sanitizer',
    fallback: 'Sanitizer: {token} cleans the value here',
  },
  sink: {
    key: 'findings.dataFlow.caption.sink',
    fallback: 'Sink: {token} reaches {target} here',
  },
}

const WITHOUT_TOKEN: Record<DataFlowLocationType, CaptionText> = {
  source: {
    key: 'findings.dataFlow.caption.sourceBare',
    fallback: 'Source: untrusted input enters here',
  },
  intermediate: {
    key: 'findings.dataFlow.caption.intermediateBare',
    fallback: 'Propagation: the value flows on here',
  },
  sanitizer: {
    key: 'findings.dataFlow.caption.sanitizerBare',
    fallback: 'Sanitizer: the value is cleaned here',
  },
  sink: {
    key: 'findings.dataFlow.caption.sinkBare',
    fallback: 'Sink: the value reaches {target} here',
  },
}

/**
 * The caption's key, fallback and params. `target` is the already translated
 * sink target (see sinkTarget), needed only for a sink.
 */
export function stepCaption(
  type: DataFlowLocationType,
  token: string,
  target: string
): CaptionText {
  const table = token ? WITH_TOKEN : WITHOUT_TOKEN
  const params: Record<string, string> = {}
  if (token) params.token = token
  if (type === 'sink') params.target = target
  return { ...(table[type] ?? table.intermediate), params }
}
