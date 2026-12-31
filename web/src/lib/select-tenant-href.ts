import { validateRedirectUrl } from '@/lib/redirect'

const PICKER = '/select-tenant'

/**
 * The organization picker, carrying the page the person was on their way to,
 * for example the request of an application that asks to be allowed. Only a
 * path of this site is carried.
 */
export function selectTenantHref(next: string | null | undefined): string {
  const safe = validateRedirectUrl(next, '/')
  if (safe === '/' || safe.startsWith(PICKER)) return PICKER
  return `${PICKER}?next=${encodeURIComponent(safe)}`
}
