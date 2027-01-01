'use client'

import { useEffect, useId, useRef, useState } from 'react'
import { Clock, KeyRound, Loader2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { SignalChip } from '@/components/ui/signal-chip'
import { Button } from '@/components/ui/button'
import { SettingsGroup, SettingsRow, SettingsSection } from '@/features/shared'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
  DialogForm,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { PasswordInput } from '@/components/password-input'
import { Skeleton } from '@/components/ui/skeleton'
import {
  ACCOUNT_RECOVERY_CODE,
  AuthenticatorSetup,
  RecoveryCodesPanel,
  StepUpDialog,
  TOTP_CODE_LENGTH,
  VerificationCodeInput,
  wrongSetupCodeText,
} from '@/components/security'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { formatDateSafe } from '@/lib/format-date'
import Link from '@/components/link'

import {
  useDisableTwoFactor,
  useEnableTwoFactor,
  useRegenerateRecoveryCodes,
  useSetupTwoFactor,
  useTwoFactorStatus,
} from '../api/use-security'
import type { TwoFactorStatus } from '../types/account.types'
import { isWrongCode } from '../lib/wrong-code'
import { ReplaceAuthenticatorDialog } from './replace-authenticator-dialog'

interface TwoFactorCardProps {
  email?: string
  /**
   * Called after 2FA is turned on, turned off or moved to a new authenticator:
   * the server signed out every other session each time.
   */
  onOtherSessionsSignedOut?: () => void
}

type DialogKind = 'enable' | 'disable' | 'regenerate' | 'replace' | null

/** "Required by Acme and the platform", or null when nobody requires 2FA. */
function useRequiredByLabel(status?: TwoFactorStatus): string | null {
  const { t } = useTranslation()
  if (!status) return null
  const orgs = status.required_by?.organizations ?? []
  const platform = !!status.required_by?.platform
  if (orgs.length > 0 && platform) {
    return t(
      'settings.twoFactor.requiredByOrgsAndPlatform',
      'Required by {orgs} and the platform',
      {
        orgs: orgs.join(', '),
      }
    )
  }
  if (orgs.length > 0) {
    return t('settings.twoFactor.requiredByOrgs', 'Required by {orgs}', { orgs: orgs.join(', ') })
  }
  if (platform) return t('settings.twoFactor.requiredByPlatform', 'Required by the platform')
  if (status.required_by_organization) {
    return t('settings.twoFactor.required', 'Required by your organization')
  }
  return null
}

/**
 * Two-factor authentication section of My account -> Security.
 */
export function TwoFactorCard({ email, onOtherSessionsSignedOut }: TwoFactorCardProps) {
  const { t } = useTranslation()
  const { status, isLoading, mutate } = useTwoFactorStatus()
  const [dialog, setDialog] = useState<DialogKind>(null)
  const [manage, setManage] = useState(false)

  const lowOnCodes = !!status?.enabled && status.recovery_codes_remaining <= 3
  const requiredBy = useRequiredByLabel(status)
  // Older servers do not send can_turn_off: the API still refuses when required.
  const canTurnOff = status?.can_turn_off !== false
  // A social-only account: no password to confirm the self-service actions.
  const throughSession = !!status?.enroll_through_session
  // While in grace only (not enforced yet), the due-date chip says it instead.
  const showRequiredBadge =
    !!requiredBy && (status?.enabled || status?.required_by_organization || !status?.grace_due_at)

  const dialogs = (
    <>
      <EnableTwoFactorDialog
        open={dialog === 'enable'}
        email={email}
        onClose={() => {
          setDialog(null)
          mutate()
        }}
        onEnabled={() => {
          mutate()
          onOtherSessionsSignedOut?.()
        }}
      />
      <DisableTwoFactorDialog
        open={dialog === 'disable'}
        onClose={() => setDialog(null)}
        onDisabled={() => {
          setDialog(null)
          mutate()
          onOtherSessionsSignedOut?.()
        }}
      />
      <ReplaceAuthenticatorDialog
        open={dialog === 'replace'}
        email={email}
        onClose={() => {
          setDialog(null)
          mutate()
        }}
        onReplaced={() => {
          mutate()
          onOtherSessionsSignedOut?.()
        }}
      />
      <RegenerateCodesDialog
        open={dialog === 'regenerate'}
        email={email}
        onClose={() => {
          setDialog(null)
          mutate()
        }}
      />
    </>
  )

  // The dialogs stand outside the branches: turning it on flips the status
  // while the backup codes are still shown.
  const body = (() => {
    if (isLoading || !status) {
      return <Skeleton className="h-16 w-full" />
    }

    if (!status.supported) {
      return (
        <SettingsSection
          framed
          card
          id="two-factor"
          className="scroll-mt-4"
          title={t('settings.twoFactor.title', 'Two-factor authentication')}
        >
          <p className="border-t border-border-subtle py-3.5 text-dense text-muted-foreground">
            {t(
              'settings.twoFactor.federated',
              "You sign in through your organization's identity provider, which handles two-factor authentication."
            )}
          </p>
        </SettingsSection>
      )
    }

    // Off: the first block of the page is the call to turn it on, and its
    // button is the only filled one (docs/specs/account-area.md, R4).
    if (!status.enabled) {
      return (
        <section
          id="two-factor"
          data-testid="two-factor-call"
          aria-label={t('settings.twoFactor.title', 'Two-factor authentication')}
          className="scroll-mt-4 rounded-lg border border-warning/40 bg-warning/5 p-4"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
            <ShieldAlert aria-hidden className="size-5 shrink-0 text-warning" />
            <div className="min-w-0 flex-[1_1_16rem]">
              <p className="text-body font-medium">
                {throughSession
                  ? t(
                      'settings.twoFactor.providerOnlyCall',
                      'Only your sign-in provider protects this account'
                    )
                  : t(
                      'settings.twoFactor.passwordOnlyCall',
                      'Only a password protects this account'
                    )}
              </p>
              <p className="text-cap text-muted-foreground">
                {t(
                  'settings.twoFactor.callHint',
                  'Turn on two-factor authentication to ask for a code at sign-in.'
                )}
              </p>
              {(requiredBy || status.grace_due_at) && (
                <p className="mt-1 flex flex-wrap items-center gap-2 text-cap">
                  {showRequiredBadge && <Badge variant="outline">{requiredBy}</Badge>}
                  {status.grace_due_at && (
                    <SignalChip icon={Clock} tone="alert">
                      {t('settings.twoFactor.dueBy', 'Required from {date}', {
                        date: formatDateSafe(status.grace_due_at),
                      })}
                    </SignalChip>
                  )}
                </p>
              )}
            </div>
            {throughSession ? (
              <Button asChild>
                <Link href="/two-factor-setup?next=%2Faccount%2Fsecurity">
                  {t('settings.twoFactor.setUp', 'Set up')}
                </Link>
              </Button>
            ) : (
              <Button
                aria-label={t('settings.twoFactor.turnOnLong', 'Turn on two-factor authentication')}
                onClick={() => setDialog('enable')}
              >
                {t('settings.twoFactor.setUp', 'Set up')}
              </Button>
            )}
          </div>
        </section>
      )
    }

    const codes =
      status.recovery_codes_remaining === 1
        ? t('settings.twoFactor.codesLeftOne', '1 backup code left')
        : t('settings.twoFactor.codesLeft', '{count} backup codes left', {
            count: status.recovery_codes_remaining,
          })
    return (
      <SettingsGroup
        id="two-factor"
        className="scroll-mt-4"
        label={t('settings.twoFactor.title', 'Two-factor authentication')}
      >
        <SettingsRow
          icon={<ShieldCheck />}
          label={t('settings.twoFactor.isOn', 'Two-factor authentication is on')}
          hint={
            <>
              <span
                data-low={lowOnCodes ? 'true' : undefined}
                className={lowOnCodes ? 'text-warning' : undefined}
              >
                {codes}
              </span>
              {showRequiredBadge && (
                <span className="ms-2">
                  <Badge variant="outline">{requiredBy}</Badge>
                </span>
              )}
              {!canTurnOff && (
                <span className="block">
                  {t(
                    'settings.twoFactor.staysOn',
                    'It stays on while required. New phone? Replace the authenticator.'
                  )}
                </span>
              )}
            </>
          }
        >
          <Button variant="outline" aria-expanded={manage} onClick={() => setManage((m) => !m)}>
            {t('settings.twoFactor.manage', 'Manage')}
          </Button>
        </SettingsRow>
        {manage && (
          <div className="flex flex-wrap gap-2 border-t border-border-subtle py-3.5">
            <Button variant="outline" onClick={() => setDialog('replace')}>
              <RefreshCw className="h-4 w-4" aria-hidden />
              {t('settings.twoFactor.replace', 'Replace authenticator')}
            </Button>
            <Button variant="outline" onClick={() => setDialog('regenerate')}>
              <KeyRound className="h-4 w-4" aria-hidden />
              {t('settings.twoFactor.newCodes', 'New backup codes')}
            </Button>
            {canTurnOff && (
              <Button
                variant="outline"
                className="text-destructive hover:text-destructive"
                onClick={() => setDialog('disable')}
              >
                {t('settings.twoFactor.turnOff', 'Turn off')}
              </Button>
            )}
          </div>
        )}
      </SettingsGroup>
    )
  })()
  return (
    <>
      {body}
      {dialogs}
    </>
  )
}

// ---------------------------------------------------------------------------

function SaveCodesConfirm({
  id,
  saved,
  onSavedChange,
}: {
  id: string
  saved: boolean
  onSavedChange: (saved: boolean) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="flex items-center gap-2">
      <Checkbox id={id} checked={saved} onCheckedChange={(v) => onSavedChange(v === true)} />
      <Label htmlFor={id} className="font-normal">
        {t('settings.twoFactor.codesSaved', 'I have saved my backup codes')}
      </Label>
    </div>
  )
}

/** Set-up for an account with a password. This session stays signed in. */
export function EnableTwoFactorDialog({
  open,
  email,
  onClose,
  onEnabled,
}: {
  open: boolean
  email?: string
  onClose: () => void
  onEnabled: () => void
}) {
  const { t } = useTranslation()
  const passwordId = useId()
  const savedId = useId()
  const { setupTwoFactor, isSettingUp } = useSetupTwoFactor()
  const { enableTwoFactor, isEnabling } = useEnableTwoFactor()
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const [saved, setSaved] = useState(false)
  // Read through a ref so the start-once effect below does not depend on t.
  const startFailedRef = useRef(
    t('settings.twoFactor.startFailed', 'Could not start two-factor setup')
  )

  // One setup call per opening (React StrictMode runs effects twice in
  // development). This browser gets the same secret again for 15 minutes.
  const requested = useRef(false)
  useEffect(() => {
    if (!open) {
      requested.current = false
      return
    }
    if (requested.current) return
    requested.current = true
    setSetup(null)
    setPassword('')
    setCode('')
    setError(null)
    setCodes(null)
    setSaved(false)
    setupTwoFactor()
      .then((res) => setSetup({ secret: res.secret, uri: res.otpauth_uri }))
      .catch((err) => setError(getErrorMessage(err, startFailedRef.current)))
  }, [open, setupTwoFactor])

  async function send(value: string) {
    if (!setup || !password || value.length !== TOTP_CODE_LENGTH || isEnabling) return
    setError(null)
    try {
      const recovery = await enableTwoFactor({ password, code: value })
      setCodes(recovery)
      onEnabled()
      toast.success(t('settings.twoFactor.enabled', 'Two-factor authentication is on'))
    } catch (err) {
      setError(
        isWrongCode(err)
          ? wrongSetupCodeText(t, setup.uri)
          : getErrorMessage(err, t('settings.twoFactor.invalidCode', 'Invalid verification code'))
      )
      setCode('')
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        // Once codes are shown, only the explicit "Done" closes the dialog.
        if (!o && (!codes || saved)) onClose()
      }}
    >
      <DialogContent>
        {codes ? (
          <>
            <DialogHeader>
              <DialogTitle>
                {t('settings.twoFactor.saveCodesTitle', 'Save your backup codes')}
              </DialogTitle>
              <DialogDescription>
                {t(
                  'settings.twoFactor.saveCodesBody',
                  'Two-factor authentication is on, and your other sessions were signed out. Use a backup code to sign in if you lose your authenticator.'
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="grid gap-4">
              <RecoveryCodesPanel codes={codes} accountLabel={email} />
              <SaveCodesConfirm id={savedId} saved={saved} onSavedChange={setSaved} />
            </DialogBody>
            <DialogFooter>
              <Button disabled={!saved} onClick={onClose}>
                {t('settings.twoFactor.done', 'Done')}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <DialogForm
            onSubmit={(e) => {
              e.preventDefault()
              void send(code)
            }}
          >
            <DialogHeader>
              <DialogTitle>
                {t('settings.twoFactor.setUpTitle', 'Set up two-factor authentication')}
              </DialogTitle>
              <DialogDescription>
                {t(
                  'settings.twoFactor.setUpBody',
                  'Scan the QR code with an authenticator app, then enter your current password and the 6-digit code it shows. Turning this on signs out your other sessions.'
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody className="space-y-4">
              <div className="flex flex-col items-center gap-3">
                {setup ? (
                  <AuthenticatorSetup uri={setup.uri} secret={setup.secret} />
                ) : isSettingUp || !error ? (
                  <Skeleton className="h-44 w-44" />
                ) : null}
              </div>
              <div className="space-y-2">
                <Label htmlFor={passwordId}>
                  {t('settings.twoFactor.currentPassword', 'Current password')}
                </Label>
                <PasswordInput
                  id={passwordId}
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={!setup || isEnabling}
                />
              </div>
              <VerificationCodeInput
                label={t('settings.twoFactor.codeLabel', 'Authentication code')}
                value={code}
                onChange={setCode}
                onComplete={(value) => void send(value)}
                disabled={!setup || isEnabling}
                error={error}
              />
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={onClose}>
                {t('settings.twoFactor.cancel', 'Cancel')}
              </Button>
              <Button
                type="submit"
                disabled={!setup || !password || code.length !== TOTP_CODE_LENGTH || isEnabling}
              >
                {isEnabling && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
                {t('settings.twoFactor.turnOn', 'Turn on')}
              </Button>
            </DialogFooter>
          </DialogForm>
        )}
      </DialogContent>
    </Dialog>
  )
}

function DisableTwoFactorDialog({
  open,
  onClose,
  onDisabled,
}: {
  open: boolean
  onClose: () => void
  onDisabled: () => void
}) {
  const { t } = useTranslation()
  const passwordId = useId()
  const { disableTwoFactor } = useDisableTwoFactor()
  const [password, setPassword] = useState('')

  useEffect(() => {
    if (open) setPassword('')
  }, [open])

  return (
    <StepUpDialog
      open={open}
      onOpenChange={(o) => !o && onClose()}
      title={t('settings.twoFactor.turnOffTitle', 'Turn off two-factor authentication')}
      description={t(
        'settings.twoFactor.turnOffBody',
        'Sign-in will need only your password. Your other sessions are signed out and we email you.'
      )}
      recovery={{ length: ACCOUNT_RECOVERY_CODE.length, groups: [...ACCOUNT_RECOVERY_CODE.groups] }}
      ready={!!password}
      destructive
      submitLabel={t('settings.twoFactor.turnOff', 'Turn off')}
      onSubmit={async (proof) => {
        if (proof.kind === 'password') return
        await disableTwoFactor({ password, code: proof.code })
        toast.success(
          t(
            'settings.twoFactor.disabled',
            'Two-factor authentication is off. Other sessions signed out.'
          )
        )
        onDisabled()
      }}
      errorMessage={(err) =>
        getErrorMessage(
          err,
          t('settings.twoFactor.disableFailed', 'Could not turn off two-factor authentication')
        )
      }
    >
      <div className="space-y-2">
        <Label htmlFor={passwordId}>
          {t('settings.twoFactor.currentPassword', 'Current password')}
        </Label>
        <PasswordInput
          id={passwordId}
          autoComplete="current-password"
          autoFocus
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </div>
    </StepUpDialog>
  )
}

function RegenerateCodesDialog({
  open,
  email,
  onClose,
}: {
  open: boolean
  email?: string
  onClose: () => void
}) {
  const { t } = useTranslation()
  const { regenerateRecoveryCodes } = useRegenerateRecoveryCodes()
  const [codes, setCodes] = useState<string[] | null>(null)

  useEffect(() => {
    if (open) setCodes(null)
  }, [open])

  if (codes) {
    return (
      <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('settings.twoFactor.newCodesTitle', 'New backup codes')}</DialogTitle>
            <DialogDescription>
              {t('settings.twoFactor.newCodesBody', 'Your old backup codes no longer work.')}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <RecoveryCodesPanel codes={codes} accountLabel={email} />
          </DialogBody>
          <DialogFooter>
            <Button onClick={onClose}>{t('settings.twoFactor.done', 'Done')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    )
  }

  return (
    <StepUpDialog
      open={open}
      onOpenChange={(o) => !o && onClose()}
      title={t('settings.twoFactor.regenerateTitle', 'Generate new backup codes')}
      description={t(
        'settings.twoFactor.regenerateBody',
        'This replaces all of your backup codes. Enter a code from your authenticator app to confirm.'
      )}
      submitLabel={t('settings.twoFactor.generate', 'Generate')}
      onSubmit={async (proof) => {
        if (proof.kind !== 'totp') return
        setCodes(await regenerateRecoveryCodes(proof.code))
      }}
      errorMessage={(err) =>
        getErrorMessage(err, t('settings.twoFactor.invalidCode', 'Invalid verification code'))
      }
    />
  )
}
