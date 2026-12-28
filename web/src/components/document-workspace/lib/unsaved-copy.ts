/**
 * Text the server does not have yet, kept in this browser.
 *
 * Only while saving fails or the page closes before it is done. A copy
 * belongs to one person in one organization (both are in the key), is dropped
 * once saved, at sign-out and on a change of organization (clearFormDrafts),
 * and after 7 days. A text that seems to hold a credential is never copied.
 */

import { UNSAVED_TEXT_PREFIX } from '@/lib/form-drafts'

export interface CopyOwner {
  /** Which set of documents ("knowledge"). */
  space: string
  tenant: string
  person: string
}

export interface UnsavedCopy {
  /** The saved draft the text began from (0: none). */
  revision: number
  title: string
  text: string
}

export interface StoredCopy extends UnsavedCopy {
  at: number
}

const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

const CREDENTIALS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY/,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  /\b(?:gh[pousr]_|github_pat_|glpat-|xox[abeoprs]-|sk-|sk_live_|AIza)[\w-]{10,}/,
  /\beyJ[\w-]{8,}\.[\w-]{8,}\./,
  /\b(?:bearer|basic)\s+[\w.~+/-]{12,}={0,2}/i,
  /[a-z][a-z0-9+.-]*:\/\/[^\s:/@]*:[^\s:/@]+@/i,
  /(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|mật khẩu|mat khau)["'`*\s]*[:=]\s*["'`]?[^\s"'`]{4,}/i,
]

/** A word of random letters and digits, as keys are. */
function randomWord(text: string): boolean {
  for (const [w] of text.matchAll(/(?<![\w/.-])[A-Za-z0-9+_-]{24,}(?![\w/.-])/g)) {
    const digits = w.replace(/\D/g, '').length
    if (digits >= 4 && /[a-z]/.test(w) && /[A-Z]/.test(w)) return true
  }
  return false
}

/**
 * Does the text seem to hold a credential? Used only to decide whether a copy
 * may stay in the browser, so a wrong yes costs little. The server decides on
 * its own what may be sent for approval.
 */
export function looksLikeCredential(text: string): boolean {
  return CREDENTIALS.some((r) => r.test(text)) || randomWord(text)
}

const keyOf = (o: CopyOwner, id: string) =>
  `${UNSAVED_TEXT_PREFIX}${o.space}:${o.tenant}:${o.person}:${id}`

function parse(raw: string | null): StoredCopy | null {
  if (!raw) return null
  try {
    const v = JSON.parse(raw) as StoredCopy
    if (typeof v.text !== 'string' || typeof v.title !== 'string') return null
    if (typeof v.at !== 'number' || Date.now() - v.at > MAX_AGE_MS) return null
    return { at: v.at, revision: Number(v.revision) || 0, title: v.title, text: v.text }
  } catch {
    return null
  }
}

/** Removes copies older than 7 days, whoever left them. */
function sweep(): void {
  const old: string[] = []
  for (let i = 0; i < localStorage.length; i++) {
    const k = localStorage.key(i)
    if (k?.startsWith(UNSAVED_TEXT_PREFIX) && !parse(localStorage.getItem(k))) old.push(k)
  }
  for (const k of old) localStorage.removeItem(k)
}

/** Keeps a copy. False: none is kept, the text is only on this screen. */
export function keepCopy(owner: CopyOwner, id: string, doc: UnsavedCopy): boolean {
  if (!owner.tenant || !owner.person) return false
  try {
    sweep()
    if (looksLikeCredential(doc.text) || looksLikeCredential(doc.title)) {
      localStorage.removeItem(keyOf(owner, id))
      return false
    }
    const { revision, title, text } = doc
    localStorage.setItem(
      keyOf(owner, id),
      JSON.stringify({ at: Date.now(), revision, title, text })
    )
    return true
  } catch {
    // Storage is full or switched off.
    return false
  }
}

export function readCopy(owner: CopyOwner, id: string): StoredCopy | null {
  try {
    sweep()
    return parse(localStorage.getItem(keyOf(owner, id)))
  } catch {
    return null
  }
}

/** Ids of this person's copies in this organization. */
export function listCopies(owner: CopyOwner): string[] {
  try {
    sweep()
    const prefix = keyOf(owner, '')
    return Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i) ?? '')
      .filter((k) => k.startsWith(prefix))
      .map((k) => k.slice(prefix.length))
  } catch {
    return []
  }
}

export function dropCopy(owner: CopyOwner, id: string): void {
  try {
    localStorage.removeItem(keyOf(owner, id))
  } catch {
    // Nothing was kept either.
  }
}
