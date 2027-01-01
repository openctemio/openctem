'use client'

/** The screens after the review for an owner without an authenticator code. */

import { type FormEvent, type ReactNode } from 'react'
import { Loader2 } from 'lucide-react'

import {
  ACCOUNT_RECOVERY_CODE,
  AuthenticatorSetup,
  RecoveryCodesPanel,
  TOTP_CODE_LENGTH,
  VerificationCodeInput,
} from '@/components/security'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  DialogBody,
  DialogDescription,
  DialogFooter,
  DialogForm,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { ApiClientError } from '@/lib/api/error-handler'
import { useDisplayUser } from '@/hooks/use-display-user'

import { refusalText } from './refusals'
import type { OwnCode } from './use-own-code'

/** Emailed codes and setup codes are six digits, like the app's. */
const MAIL_CODE_LENGTH = TOTP_CODE_LENGTH

export function OwnCodeSteps({
  own,
  provider,
  orgName,
  reason,
  signInWith,
  canLosePhone,
  onCancel,
  onSaved,
}: {
  own: OwnCode
  /** The name of the provider being turned on. */
  provider: string
  orgName: string
  reason?: string | null
  signInWith: string
  /** The account proves itself by mail: a new phone can be set up here. */
  canLosePhone: boolean
  onCancel: () => void
  onSaved: () => void
}) {
  const { t } = useTranslation()
  const phone = useIsMobile()
  const user = useDisplayUser()
  const email = user?.email ?? ''

  if (own.step === 'done') {
    const on = !own.refused && !own.newPhone
    // An authenticator the account already had: nothing to save.
    const noCodes = own.codes.length === 0
    return (
      <>
        <DialogHeader>
          <DialogTitle>
            {on
              ? t('settings.ssoSetup.own.done.title', '{provider} is on', { provider })
              : noCodes
                ? t('settings.ssoSetup.own.done.notOn', 'The connection is not on yet')
                : t('settings.ssoSetup.own.done.codes', 'Save your recovery codes')}
          </DialogTitle>
          {!noCodes && (
            <DialogDescription>
              {t(
                'settings.ssoSetup.own.done.text',
                'Save these recovery codes. Each works once if you lose your phone.'
              )}
            </DialogDescription>
          )}
        </DialogHeader>
        <DialogBody className="space-y-4">
          {own.refused && (
            // submit-error-ok: the outcome this step shows
            <Alert variant="destructive">
              <AlertDescription>
                {t(
                  'settings.ssoSetup.own.refused',
                  'Your authenticator app is ready, but the connection is not on yet. {reason}',
                  { reason: refusalText(t, new ApiClientError('', own.refused, 409)) }
                )}
              </AlertDescription>
            </Alert>
          )}
          {!noCodes && <RecoveryCodesPanel codes={own.codes} accountLabel={email} />}
        </DialogBody>
        <DialogFooter>
          <Button type="button" onClick={onSaved}>
            {noCodes
              ? t('settings.ssoSetup.own.leave', 'Close')
              : t('settings.ssoSetup.own.done.button', 'I have saved them')}
          </Button>
        </DialogFooter>
      </>
    )
  }

  if (own.step === 'lost') {
    return (
      <Step
        title={t('settings.ssoSetup.own.lost.title', 'Use a new phone')}
        description={t(
          'settings.ssoSetup.own.lost.text',
          "Enter one recovery code. The old phone's codes stop working."
        )}
        own={own}
        ready={own.recovery.length === ACCOUNT_RECOVERY_CODE.length}
        onSubmit={own.continueLost}
        onCancel={onCancel}
      >
        <VerificationCodeInput
          label={t('settings.ssoSetup.own.lost.label', 'Recovery code')}
          mode="alphanumeric"
          length={ACCOUNT_RECOVERY_CODE.length}
          groups={[...ACCOUNT_RECOVERY_CODE.groups]}
          value={own.recovery}
          onChange={own.setRecovery}
          disabled={own.busy}
          autoFocus
        />
        {/* empty-state-ok: a hint under the recovery code field, not an empty section */}
        <p className="text-muted-foreground text-sm">
          {t(
            'settings.ssoSetup.own.lost.noCodes',
            'No recovery codes? Ask your platform administrator to reset it.'
          )}
        </p>
      </Step>
    )
  }

  if (own.step === 'mail') {
    return (
      <Step
        title={t('settings.ssoSetup.own.mail.title', 'Check your email')}
        own={own}
        ready={own.code.length === MAIL_CODE_LENGTH}
        onSubmit={() => void own.prove()}
        onCancel={onCancel}
      >
        <VerificationCodeInput
          label={t('settings.ssoSetup.own.mail.label', 'Code sent to {email}', { email })}
          length={MAIL_CODE_LENGTH}
          value={own.code}
          onChange={own.setCode}
          error={own.error}
          disabled={own.busy}
          autoFocus
        />
        {own.wait > 0 ? (
          <p className="text-muted-foreground text-sm">
            {t(
              'settings.ssoSetup.own.mail.wait',
              'You can send again in {n, plural, one {# second} other {# seconds}}',
              {
                n: own.wait,
              }
            )}
          </p>
        ) : (
          <Button
            type="button"
            variant="link"
            size="inline"
            disabled={own.busy}
            onClick={() => void own.sendMail()}
          >
            {t('settings.ssoSetup.own.mail.again', 'Send again')}
          </Button>
        )}
      </Step>
    )
  }

  if (own.step === 'setup-code') {
    return (
      <Step
        title={t('settings.ssoSetup.own.last.title', 'You need a setup code')}
        description={
          reason === 'no_mail'
            ? t(
                'settings.ssoSetup.own.last.noMail',
                'This installation sends no email. Ask your platform administrator to get you a code from the console.'
              )
            : reason === 'not_confirmed'
              ? t(
                  'settings.ssoSetup.own.last.notConfirmed',
                  '{provider} did not confirm a new sign-in. Ask whoever runs it to add auth_time to the app, or ask your platform administrator for a code.',
                  { provider: signInWith }
                )
              : reason === 'address'
                ? t(
                    'settings.ssoSetup.own.last.address',
                    'We cannot send a code to your address. Ask your platform administrator to get you a code from the console.'
                  )
                : t(
                    'settings.ssoSetup.own.last.other',
                    'Ask your platform administrator to get you a code from the console.'
                  )
        }
        own={own}
        ready={own.code.length === MAIL_CODE_LENGTH}
        onSubmit={() => void own.prove()}
        onCancel={onCancel}
      >
        <VerificationCodeInput
          label={t('settings.ssoSetup.own.last.label', 'Setup code')}
          length={MAIL_CODE_LENGTH}
          value={own.code}
          onChange={own.setCode}
          error={own.error}
          disabled={own.busy}
          autoFocus
        />
      </Step>
    )
  }

  return (
    <Step
      title={
        own.existing
          ? t('settings.ssoSetup.own.app.existingTitle', 'Enter a code from your authenticator app')
          : phone
            ? t('settings.ssoSetup.own.app.phoneTitle', 'Add to your authenticator app')
            : t('settings.ssoSetup.own.app.title', 'Scan with your authenticator app')
      }
      own={own}
      ready={own.code.length === TOTP_CODE_LENGTH}
      submit={own.newPhone ? undefined : t('settings.ssoSetup.review.turnOn', 'Turn on')}
      onSubmit={() => void own.confirmApp()}
      onCancel={onCancel}
    >
      {own.setup && <AuthenticatorSetup uri={own.setup.uri} secret={own.setup.secret} />}
      <VerificationCodeInput
        label={t('settings.ssoSetup.own.app.label', 'Code from the app')}
        value={own.code}
        onChange={own.setCode}
        error={own.error}
        disabled={own.busy}
      />
      {!own.newPhone && (
        <p className="text-muted-foreground text-sm">
          {t('settings.ssoSetup.own.app.what', 'This code turns on {provider} for {org}.', {
            provider,
            org: orgName,
          })}
        </p>
      )}
      {own.existing && canLosePhone && (
        <Button
          type="button"
          variant="link"
          size="inline"
          disabled={own.busy}
          onClick={own.lostPhone}
        >
          {t('settings.ssoSetup.own.lost.link', 'Lost your phone?')}
        </Button>
      )}
    </Step>
  )
}

function Step({
  title,
  description,
  own,
  ready,
  submit,
  onSubmit,
  onCancel,
  children,
}: {
  title: string
  description?: string
  own: OwnCode
  ready: boolean
  submit?: string
  onSubmit: () => void
  onCancel: () => void
  children: ReactNode
}) {
  const { t } = useTranslation()
  const send = (e: FormEvent) => {
    e.preventDefault()
    if (ready && !own.busy) onSubmit()
  }
  // A code field shows its own error; the lost-phone step has none.
  const formError = own.step === 'lost' ? own.error : null
  return (
    <DialogForm onSubmit={send}>
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        {description && <DialogDescription>{description}</DialogDescription>}
      </DialogHeader>
      <DialogBody className="space-y-4">{children}</DialogBody>
      <DialogSubmitError message={formError} />
      <DialogFooter>
        {(own.step === 'lost' || (own.newPhone && own.step !== 'app' && own.step !== 'done')) && (
          <Button
            type="button"
            variant="ghost"
            className="sm:me-auto"
            disabled={own.busy}
            onClick={own.back}
          >
            {t('settings.ssoSetup.own.back', 'Back')}
          </Button>
        )}
        <Button type="button" variant="outline" disabled={own.busy} onClick={onCancel}>
          {t('settings.ssoSetup.cancel', 'Cancel')}
        </Button>
        <Button type="submit" disabled={!ready || own.busy}>
          {own.busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
          {submit ?? t('settings.ssoSetup.own.go', 'Continue')}
        </Button>
      </DialogFooter>
    </DialogForm>
  )
}
