'use client'

import useSWR from 'swr'

import Link from '@/components/link'
import { StepUpDialog, type StepUpProofInput } from '@/components/security/step-up-dialog'
import { stepUpErrorMessage } from '@/components/step-up-dialog'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { ApiClientError, get } from '@/lib/api'
import { describeApiError } from '@/lib/api/error-message'
import { STEP_UP_ENDPOINT, type StepUpState } from '@/lib/api/step-up'

import { disconnectSSO, useSSORemoval } from '../api/use-organization-sso'
import type { OrganizationSSODisconnected } from '../types'

/** Refusals of the proof itself; anything else is about the connection. */
const PROOF_CODES = new Set(['STEP_UP_FAILED', 'STEP_UP_CODE_USED', 'ACCOUNT_LOCKED'])

interface DisconnectSSODialogProps {
  connectionId: string
  provider: string
  onClose: () => void
  onDone: (result: OrganizationSSODisconnected) => void
  /** The server refused because members could not get in without it. */
  onLastConnection: () => void
}

/**
 * Says what disconnecting does and takes the typed proof. The code is never
 * sent on its own: the person presses Disconnect.
 */
export function DisconnectSSODialog({
  connectionId,
  provider,
  onClose,
  onDone,
  onLastConnection,
}: DisconnectSSODialogProps) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const removal = useSSORemoval(connectionId)
  const proof = useSWR<StepUpState>([STEP_UP_ENDPOINT, connectionId], () =>
    get<StepUpState>(STEP_UP_ENDPOINT, { _skipStepUpRetry: true })
  )
  const method = proof.data?.method ?? null
  const organization = currentTenant?.name ?? ''
  const facts = removal.data

  const submit = async (input: StepUpProofInput) => {
    try {
      onDone(
        await disconnectSSO(
          connectionId,
          input.kind === 'password' ? { password: input.password } : { totp: input.code }
        )
      )
    } catch (err) {
      if (err instanceof ApiClientError && err.code === 'LAST_SSO_CONNECTION') {
        onLastConnection()
        return
      }
      throw err
    }
  }

  const errorMessage = (err: unknown) =>
    err instanceof ApiClientError && (PROOF_CODES.has(err.code) || err.statusCode === 400)
      ? stepUpErrorMessage(t, err, method)
      : describeApiError(err, t).message

  const close = (
    <Button type="button" variant="outline" onClick={onClose}>
      {t('components.stepUp.cancel', 'Cancel')}
    </Button>
  )
  const failed = removal.error ?? proof.error
  const notice = failed
    ? {
        body: (
          <p className="text-sm text-destructive" role="alert">
            {describeApiError(failed, t).message}
          </p>
        ),
        actions: close,
      }
    : method === 'fresh_sign_in'
      ? {
          body: (
            <p className="text-sm text-muted-foreground">
              {t('orgSso.disconnect.needsApp', 'Add an authenticator app to your account first.')}
            </p>
          ),
          actions: (
            <>
              {close}
              <Button asChild>
                <Link href="/account/security">
                  {t('orgSso.disconnect.openSecurity', 'Account security')}
                </Link>
              </Button>
            </>
          ),
        }
      : undefined

  return (
    <StepUpDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t('orgSso.disconnect.title', 'Disconnect {provider} from {organization}?', {
        provider,
        organization,
      })}
      factor={method === 'password' ? 'password' : 'totp'}
      autoSubmit={false}
      destructive
      submitIcon={null}
      submitLabel={t('orgSso.disconnect.confirm', 'Disconnect')}
      loading={!failed && (!facts || !method)}
      notice={notice}
      onSubmit={submit}
      errorMessage={errorMessage}
    >
      {facts && (
        <div className="space-y-3">
          <dl className="divide-y divide-border-subtle text-sm">
            <div className="flex justify-between gap-4 py-2">
              <dt>{t('orgSso.disconnect.canSignIn', 'Sign in this way')}</dt>
              <dd className="font-medium tabular-nums">
                {t('orgSso.disconnect.ofPeople', '{used} of {total} people', {
                  used: facts.can_sign_in,
                  total: facts.members,
                })}
              </dd>
            </div>
            <div className="flex justify-between gap-4 py-2">
              <dt>{t('orgSso.disconnect.noOtherWay', 'No other way in')}</dt>
              <dd className="font-medium tabular-nums">
                {t('orgSso.disconnect.people', '{count, plural, one {# person} other {# people}}', {
                  count: facts.may_lose_access,
                })}
              </dd>
            </div>
          </dl>
          <p className="text-sm text-muted-foreground">
            {t(
              'orgSso.disconnect.effect',
              'They are signed out of {organization} now. If you connect the same directory again, nobody has to link again.',
              { organization }
            )}
          </p>
          {facts.ends_own_session && (
            <p className="text-sm font-medium" role="status">
              {t('orgSso.disconnect.self', 'You will be signed out too.')}
            </p>
          )}
        </div>
      )}
    </StepUpDialog>
  )
}
