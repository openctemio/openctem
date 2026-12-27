/**
 * What the panel keeps in this browser tab across a reload: the open
 * conversation and the question that has no answer yet. One entry, tied to the
 * person and the organization; another one's is removed on sight, and signing
 * out removes it (clearKept).
 */
export interface Kept {
  conversationId: string | null
  question: string
}

const KEY = 'assistant'

export function readKept(owner: string): Kept | null {
  try {
    const raw = sessionStorage.getItem(KEY)
    if (!raw) return null
    const v = JSON.parse(raw) as { owner?: unknown } & Partial<Kept>
    if (v.owner !== owner) {
      sessionStorage.removeItem(KEY)
      return null
    }
    return {
      conversationId: typeof v.conversationId === 'string' ? v.conversationId : null,
      question: typeof v.question === 'string' ? v.question : '',
    }
  } catch {
    return null // storage is blocked: nothing is kept
  }
}

export function writeKept(owner: string, kept: Kept): void {
  try {
    if (!kept.conversationId && !kept.question) sessionStorage.removeItem(KEY)
    else sessionStorage.setItem(KEY, JSON.stringify({ owner, ...kept }))
  } catch {
    // Blocked or full: the panel works without it.
  }
}

export function clearKept(): void {
  try {
    sessionStorage.removeItem(KEY)
  } catch {
    // Blocked.
  }
}
