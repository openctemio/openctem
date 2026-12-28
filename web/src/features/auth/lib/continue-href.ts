/**
 * The page after a sign-in, from the landing (sign-in-landing.ts). Pure, so
 * the routing rules are unit-tested; `next` is always validated as a
 * same-origin path before it is used (no open redirect).
 */

import { twoFactorSetupHref, welcomeNoticeHref } from '@/lib/auth/refresh-failure'
import { ACCOUNT_ONLY_PAGES, CONTINUE_PATH, ACCOUNT_HOME_PATH } from '@/lib/middleware/config'
import { validateRedirectUrl } from '@/lib/redirect'

import { isInvitationReturnTo } from './self-register'
import type { Landing } from './sign-in-landing'

/** The route that decides the landing for the session in the cookies. */
export { CONTINUE_PATH }

/** On /account/organizations: the landing could not start an account session (no loop). */
export const CONTINUE_FAILED_PARAM = 'start_failed'

/** `org`: the slug of the organization whose single sign-on was used, if any. */
export function continueHref(next: string, org?: string): string {
  const safe = validateRedirectUrl(next, '/')
  const query = [
    ...(safe === '/' ? [] : [`next=${encodeURIComponent(safe)}`]),
    ...(org ? [`org=${encodeURIComponent(org)}`] : []),
  ]
  return query.length ? `${CONTINUE_PATH}?${query.join('&')}` : CONTINUE_PATH
}

/**
 * Pages an account-only session may land on: the account pages and the
 * invitation page. Plain string work on the (already validated, same-origin)
 * path, no pattern that could run long on a crafted value.
 */
function accountSessionMayOpen(path: string): boolean {
  const cut = Math.min(...['?', '#'].map((c) => path.indexOf(c)).filter((i) => i >= 0), path.length)
  let bare = path.slice(0, cut)
  while (bare.length > 1 && bare.endsWith('/')) bare = bare.slice(0, -1)
  return (ACCOUNT_ONLY_PAGES as readonly string[]).includes(bare) || bare === '/invitations'
}

export function landingHref(landing: Landing, rawNext: string | null | undefined): string {
  const next = validateRedirectUrl(rawNext, '/')
  switch (landing.kind) {
    case 'organization':
      return next
    case 'choose':
      // An invitation needs no organization: accepting it opens the new one.
      return isInvitationReturnTo(next) ? next : '/select-tenant'
    case 'two_factor':
      return twoFactorSetupHref(next, landing.tenantId)
    case 'account':
      if (next !== '/' && accountSessionMayOpen(next)) return next
      // Refused by the one organization: the account space says why
      // (welcomeNoticeHref keeps only known codes and a slug).
      return landing.refusal
        ? welcomeNoticeHref(landing.refusal.code, landing.refusal.slug)
        : ACCOUNT_HOME_PATH
    case 'unavailable':
      return `${ACCOUNT_HOME_PATH}?${CONTINUE_FAILED_PARAM}=1`
    case 'signed_out':
      return '/login'
  }
}
