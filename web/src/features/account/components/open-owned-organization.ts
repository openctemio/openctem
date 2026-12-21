import { toast } from 'sonner'

import { selectTenantAction } from '@/features/auth/actions/local-auth-actions'
import {
  refreshFailureAction,
  twoFactorSetupHref,
  welcomeNoticeHref,
} from '@/lib/auth/refresh-failure'
import { navigateAfterSessionChange } from '@/lib/session-navigation'

type T = (key: string, fallback?: string, vars?: Record<string, string>) => string

/**
 * Opens an organization the account just became owner of, with the account
 * session's own call: the API decides, no cached organization list is
 * involved (it may not hold the new organization yet). Never silent: success
 * navigates, and every refusal says why or goes to the step that fixes it
 * (two-factor setup, sign in).
 */
export async function openOwnedOrganization(
  inv: { organization_id: string; organization_name: string },
  t: T
): Promise<void> {
  const res = await selectTenantAction(inv.organization_id)
  if (res.success) {
    navigateAfterSessionChange('/', { replace: true })
    return
  }
  switch (refreshFailureAction(res.status ?? 0, res.code)) {
    case 'two_factor_setup':
      window.location.assign(twoFactorSetupHref('/', inv.organization_id))
      return
    case 'account_space':
      // The organization asks for its own sign-in or similar: the account space names the step.
      window.location.assign(welcomeNoticeHref(res.code))
      return
    case 'sign_out':
      toast.error(
        t('account.ownershipInvitations.sessionExpired', 'Your session expired. Sign in again.')
      )
      navigateAfterSessionChange('/login', { replace: true })
      return
    default:
      toast.error(
        t(
          'account.ownershipInvitations.openFailed',
          'Could not open {name}. Try again, or open it from My account.',
          { name: inv.organization_name }
        )
      )
  }
}
