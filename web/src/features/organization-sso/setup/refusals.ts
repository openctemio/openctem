import type { useTranslation } from '@/context/i18n-provider'
import { stepUpProofErrorMessage } from '@/components/security/step-up-dialog'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'

type Translate = ReturnType<typeof useTranslation>['t']

export const refusalCode = (err: unknown): string => (err instanceof ApiClientError ? err.code : '')

/** The setup is gone: discarded, turned on, or another organization's page. */
export const isGone = (err: unknown): boolean =>
  err instanceof ApiClientError && err.statusCode === 404

/** A refusal of the typed code, to show on the code field. */
export function isProofRefusal(err: unknown): boolean {
  const code = refusalCode(err)
  return (
    code.startsWith('STEP_UP_') ||
    code === 'ACCOUNT_LOCKED' ||
    (err instanceof ApiClientError && err.statusCode === 429)
  )
}

/** What a refusal of the sign-in settings means, in the screen's words. */
export function refusalText(t: Translate, err: unknown): string {
  if (isProofRefusal(err)) return stepUpProofErrorMessage(t, err)
  switch (refusalCode(err)) {
    case 'SET_BY_PLATFORM_ADMINISTRATOR':
      return t(
        'settings.ssoSetup.refusal.platform',
        'Set by your platform administrator. You can see it here but not change it.'
      )
    case 'DRAFT_CHANGED':
      return t(
        'settings.ssoSetup.refusal.changed',
        'Someone just changed this setup. Look at it again.'
      )
    case 'DRAFT_EXISTS':
      return t(
        'settings.ssoSetup.refusal.exists',
        'A setup for this provider is already being prepared.'
      )
    case 'TEST_NEEDED':
      if (err instanceof ApiClientError && err.details?.by === 'you') {
        return t(
          'settings.ssoSetup.refusal.testByYou',
          'You are the only owner and sign in with this connection. Test it with your own account first.'
        )
      }
      return t(
        'settings.ssoSetup.refusal.testNeeded',
        'Test this setup first. It changed, or the last test is more than 7 days old.'
      )
    case 'CLIENT_SECRET_EXPIRED':
      return t(
        'settings.ssoSetup.refusal.secretExpired',
        'The client secret has expired. Create a new one at Microsoft, then test again.'
      )
    case 'OTHER_DIRECTORY':
      return t(
        'settings.ssoSetup.refusal.otherDirectory',
        'Another directory is connected. Disconnect it first.'
      )
    case 'SSO_CHANGE_WAITING':
      return t(
        'settings.ssoSetup.refusal.changeWaiting',
        'Your platform administrator proposed a change too. Approve or decline it under Joining first.'
      )
    case 'SSO_LOCKED':
      return t('settings.ssoSetup.refusal.locked', 'Locked by your platform administrator')
    default:
      return getErrorMessage(
        err,
        t('settings.ssoSetup.refusal.other', 'It did not work. Try again.')
      )
  }
}
