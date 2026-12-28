/**
 * What the sign-in page keeps when a tab left open during an upgrade reloads
 * (src/lib/deployment-skew.ts): the email address, in this tab only, removed
 * as it is read. Never the password.
 */
const KEY = 'openctem.sign-in-reloaded'

export function keepSignInEmail(email: string): void {
  try {
    window.sessionStorage.setItem(KEY, JSON.stringify({ email }))
  } catch {
    // Storage unavailable: the page reloads with an empty field.
  }
}

/** The kept address ('' when none was typed), or null when there was no such reload. */
export function takeSignInEmail(): string | null {
  try {
    const raw = window.sessionStorage.getItem(KEY)
    if (raw === null) return null
    window.sessionStorage.removeItem(KEY)
    const { email } = JSON.parse(raw) as { email?: unknown }
    return typeof email === 'string' ? email : ''
  } catch {
    return null
  }
}
