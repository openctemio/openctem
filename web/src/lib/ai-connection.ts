/** An AI model connection as its two forms edit it (Settings > AI, console). */
import { parallelText, validParallel } from './ai-parallel'

/** A provider whose address the administrator enters. */
const OWN_ADDRESS = [
  'openai_compatible',
  'anthropic_compatible',
  'openai_responses',
  'gemini_compatible',
]
export const isOwnAddress = (provider: string) => OWN_ADDRESS.includes(provider)

/** Where the key goes at an own address; anything else is the name of a header. */
export const AI_SIGN_INS = ['', 'bearer', 'x-api-key', 'api-key', 'none'] as const

export const MAX_AI_CALLS_PER_MINUTE = 6000
export const MIN_AI_ANSWER_SECONDS = 10
export const MAX_AI_ANSWER_SECONDS = 600

/** What the API holds; 0 and '' are "not chosen". */
export interface AIConnectionOptions {
  sign_in?: string
  max_parallel?: number
  calls_per_minute?: number
  tenant_calls_per_minute?: number
  answer_seconds?: number
  ca_pem?: string
}

/** The same while somebody types. */
export interface AIConnectionDraft {
  signIn: string
  parallel: string
  perMinute: string
  tenantPerMinute: string
  answerSeconds: string
  caPem: string
  /** null: the saved ones stay (none when there are none). */
  headers: ExtraHeader[] | null
}

/** A saved certificate authority; expires_on is a day (YYYY-MM-DD). */
export interface AIAuthority {
  name: string
  expires_on: string
  expired: boolean
}

/** An extra header while somebody types; a saved value is never read back. */
export interface ExtraHeader {
  name: string
  value: string
}

export const MAX_AI_HEADERS = 10

export const connectionDraft = (s: AIConnectionOptions): AIConnectionDraft => ({
  signIn: s.sign_in ?? '',
  parallel: parallelText(s.max_parallel),
  perMinute: parallelText(s.calls_per_minute),
  tenantPerMinute: parallelText(s.tenant_calls_per_minute),
  answerSeconds: parallelText(s.answer_seconds),
  caPem: s.ca_pem ?? '',
  headers: null,
})

/** Sign-in and authority count only where the address is one's own. */
export function connectionOptions(
  d: AIConnectionDraft,
  provider: string
): Required<AIConnectionOptions> {
  const own = isOwnAddress(provider)
  return {
    sign_in: own ? d.signIn.trim().toLowerCase() : '',
    max_parallel: Number(d.parallel.trim()),
    calls_per_minute: Number(d.perMinute.trim()),
    tenant_calls_per_minute: Number(d.tenantPerMinute.trim()),
    answer_seconds: Number(d.answerSeconds.trim()),
    ca_pem: own ? d.caPem.trim() : '',
  }
}

/** The extra headers to send along when they were edited; {} removes the saved ones. */
export function headersPatch(
  d: AIConnectionDraft,
  provider: string
): { headers?: Record<string, string> } {
  if (d.headers === null || !isOwnAddress(provider)) return {}
  return {
    headers: Object.fromEntries(
      d.headers.map((h) => [h.name.trim().toLowerCase(), h.value.trim()])
    ),
  }
}

/** The fields that differ from the saved ones. */
export function changedOptions(
  d: AIConnectionDraft,
  saved: AIConnectionOptions,
  provider: string
): AIConnectionOptions {
  const next = connectionOptions(d, provider)
  const before = connectionOptions(connectionDraft(saved), provider)
  return Object.fromEntries(
    Object.entries(next).filter(([k, v]) => v !== before[k as keyof AIConnectionOptions])
  )
}

const inRange = (v: string, min: number, max: number) => {
  const n = Number(v.trim())
  return v.trim() === '' || (Number.isInteger(n) && n >= min && n <= max)
}

export const validPerMinute = (v: string) => inRange(v, 1, MAX_AI_CALLS_PER_MINUTE)
export const validAnswerSeconds = (v: string) =>
  inRange(v, MIN_AI_ANSWER_SECONDS, MAX_AI_ANSWER_SECONDS)
/** One organization's share is never above the whole. */
export const validTenantPerMinute = (share: string, whole: string) =>
  validPerMinute(share) && (!whole.trim() || Number(share.trim()) <= Number(whole.trim()))
export const validSignIn = (v: string) => /^[A-Za-z0-9_-]{0,64}$/.test(v.trim())

/** Every header has a name of its own and a value. */
export const validHeaders = (headers: ExtraHeader[] | null) =>
  headers === null ||
  (headers.length <= MAX_AI_HEADERS &&
    headers.every((h) => validHeaderName(h.name) && validHeaderValue(h.value)) &&
    new Set(headers.map((h) => h.name.trim().toLowerCase())).size === headers.length)
export const validHeaderName = (v: string) => v.trim() !== '' && validSignIn(v)
export const validHeaderValue = (v: string) => /^[\x20-\x7e]{1,2048}$/.test(v.trim())

export const validDraft = (d: AIConnectionDraft) =>
  validParallel(d.parallel) &&
  validPerMinute(d.perMinute) &&
  validTenantPerMinute(d.tenantPerMinute, d.perMinute) &&
  validAnswerSeconds(d.answerSeconds) &&
  validSignIn(d.signIn) &&
  validHeaders(d.headers)

/** The address the server calls for what was entered, or '' when it is none. */
export function requestAddress(provider: string, baseUrl: string, model = ''): string {
  const [, root, rest] = /^(https?:\/\/[^/\s]+)(.*)$/i.exec(baseUrl.trim()) ?? []
  if (!isOwnAddress(provider) || !root) return ''
  const path = rest.replace(/\/+$/, '')
  if (provider === 'anthropic_compatible') {
    return `${root}${path.replace(/\/messages$/, '').replace(/\/v1$/, '')}/v1/messages`
  }
  if (provider === 'gemini_compatible') {
    const at = path.replace(/\/models(\/[^/]*)?$/, '')
    const version = /\/v\d+[a-z0-9]*(\/|$)/.test(at) ? '' : '/v1beta'
    const name = encodeURIComponent(model.trim()).replace(/%(40|3A)/g, decodeURIComponent)
    return `${root}${at}${version}/models/${name || '…'}:generateContent`
  }
  if (provider === 'openai_responses') return `${root}${path.replace(/\/responses$/, '')}/responses`
  return `${root}${path.replace(/\/chat\/completions$/, '')}/chat/completions`
}

/** What a connection test found out, for an organization and for the platform. */
export interface AITestFindings {
  /** It works, but without the JSON option. */
  json_refused?: boolean
  /** It does not report tokens; they are estimated. */
  usage_missing?: boolean
  /** The names the server has for "model". */
  models?: string[]
  /** The server refused to list them to this key. */
  list_denied?: boolean
  /** The model that was tested. */
  model?: string
  /** Whether a question as long as a typical finding fits. */
  window?: 'fits' | 'too_small' | 'not_checked' | ''
  /** The provider that answers at the address, when the chosen one does not. */
  format?: string
}

/** That provider, when the form can offer it. */
export const foundFormat = (format: unknown, providers: readonly string[]) =>
  typeof format === 'string' && isOwnAddress(format) && providers.includes(format) ? format : ''

/** A test may take longer than another request: a model can still be loading. */
export const AI_TEST_TIMEOUT = 60_000
