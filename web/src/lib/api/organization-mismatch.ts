/**
 * The web server refused a request because the page and the session name
 * different organizations (409 ORGANIZATION_MISMATCH, src/lib/page-organization.ts).
 * Nothing reached the API. The API client puts the session right on its own
 * (client.ts, `alignOrganization`); a refused write is not sent again on its
 * own, so the person is told once and keeps the form.
 */

import { toast } from 'sonner'

import { getDictionary, translate } from '@/lib/i18n'
import { ORGANIZATION_MISMATCH_CODE } from '@/lib/page-organization'

/** Stable toast id: several refused requests show one toast. */
const TOAST_ID = 'organization-mismatch'

export function isOrganizationMismatch(
  err: { statusCode?: number; code?: string } | null | undefined
): boolean {
  return !!err && err.statusCode === 409 && err.code === ORGANIZATION_MISMATCH_CODE
}

function text(key: string, fallback: string): string {
  const locale = typeof document === 'undefined' ? undefined : document.documentElement.lang
  return translate(getDictionary(locale), key, fallback)
}

export function organizationMismatchMessage(): string {
  return text(
    'org.mismatch.message',
    'Another tab had changed the organization, so nothing was sent. Check the page and try again.'
  )
}

/** For a read: nothing was to be saved. */
export function organizationMismatchReadMessage(): string {
  return text(
    'org.mismatch.readMessage',
    'Another tab changed the organization, so this could not be loaded. Reload the page.'
  )
}

/** Tells the person once that their change was not saved. */
export function notifyOrganizationMismatch(): void {
  if (typeof window === 'undefined') return
  toast.error(text('org.mismatch.title', 'Not saved'), {
    id: TOAST_ID,
    description: organizationMismatchMessage(),
  })
}
