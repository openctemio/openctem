/**
 * The organization a person opened last in this browser, so the "Select an
 * organization" page can offer it first. Only its id is kept, in this
 * browser's local storage; it is matched against the list the server gave
 * this sign-in and never sent anywhere, so an id left by another account
 * simply matches nothing.
 */

const KEY = 'tenant.lastOpened'

export function readLastOrganization(): string | null {
  try {
    return window.localStorage.getItem(KEY)
  } catch {
    // Storage can be blocked: the list then keeps the server's order.
    return null
  }
}

export function rememberLastOrganization(id: string): void {
  try {
    window.localStorage.setItem(KEY, id)
  } catch {
    // Nothing to do: remembering is a convenience.
  }
}

/** The list with the last opened organization first; unchanged when unknown. */
export function lastOpenedFirst<T extends { id: string }>(list: T[], lastId: string | null): T[] {
  if (!lastId) return list
  const last = list.find((t) => t.id === lastId)
  if (!last || list[0] === last) return list
  return [last, ...list.filter((t) => t !== last)]
}
