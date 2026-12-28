/**
 * The label the API puts on what an AI or an API key wrote (`via` on a
 * record; docs/architecture/via-label.md): what did it, and for whom. The
 * server sets it from the credential, and leaves it out for a reader who may
 * not know. The console never derives one from other fields.
 */
import type { TranslateVars } from '@/lib/i18n'
import { toDisplayText } from '@/lib/untrusted-text'

export interface ApiVia {
  id?: string
  /** connected (an application a person connected), ai_agent or api_key. */
  kind: string
  name: string
  publisher?: string
  /** Somebody other than the application vouches for it. Absent: unknown. */
  verified?: boolean
  /** A person applied what the AI suggested. */
  suggested?: boolean
  /** Nobody gave an AI agent this work; person is then who answered for it. */
  automatic?: boolean
  person?: { id: string; name?: string }
  /** That person's account no longer exists. */
  former_member?: boolean
}

type T = (key: string, fallback?: string, vars?: TranslateVars) => string

/** The label of an answer, or undefined when there is none. */
export function readVia(value: unknown): ApiVia | undefined {
  if (!value || typeof value !== 'object') return undefined
  const v = value as Partial<ApiVia>
  return typeof v.kind === 'string' && typeof v.name === 'string' ? (v as ApiVia) : undefined
}

/** Which AI mark the label takes; none for an API key. */
export function viaMark(via: ApiVia): 'ai_agent' | 'ai_application' | undefined {
  if (via.kind === 'api_key') return undefined
  // A kind this console does not know yet is marked too, never left out.
  return via.kind === 'ai_agent' ? 'ai_agent' : 'ai_application'
}

/** What follows an AI agent nobody gave the work to. */
export function viaByItself(t: T): string {
  return t('components.via.byItself', ', ran by itself')
}

/** What follows the person: ", via Claude". The whole text without a person. */
export function viaRest(t: T, via: ApiVia, hasPerson: boolean): string {
  const name = toDisplayText(via.name, 80)
  if (via.automatic) return `${name}${viaByItself(t)}`
  if (via.kind === 'api_key')
    return hasPerson
      ? t('components.via.key', ', via API key {name}', { name })
      : t('components.via.keyAlone', 'API key {name}', { name })
  if (!hasPerson) return name
  return via.suggested
    ? t('components.via.suggested', ', on a suggestion from {name}', { name })
    : t('components.via.through', ', via {name}', { name })
}

/** The line as plain words, for a summary, a menu or a screen reader. */
export function viaSentence(t: T, person: string | undefined, via: ApiVia): string {
  // The person who answers for an AI agent that ran by itself did not do this.
  const who = via.automatic ? '' : toDisplayText(person ?? '', 200)
  return `${who}${viaRest(t, via, !!who)}`
}
