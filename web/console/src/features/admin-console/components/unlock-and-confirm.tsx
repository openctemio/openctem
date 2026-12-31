'use client'

/**
 * One code unlocks and confirms (study 915): an action started from its own
 * button while the console session is read-only asks once, in its own dialog.
 * The server decides which actions a confirmation may carry, and on what.
 */
import { useId, useState } from 'react'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { adminElevate, useRefreshAdminSession } from '../api/use-admin-session'
import { useConsoleFactors } from '../api/use-console-factors'
import { usePlatformRoles } from '../api/use-platform-roles'
import { adminMayUnlock, elevationChoices } from '../types'
import { useAdminOrNull } from './admin-console-shell'
import { stepUpErrorMessage, REASON_MAX, REASON_MIN } from './admin-confirm-dialog'
import { StepUpCodeField, stepUpCodeReady, useStepUpCodeOptional } from './step-up-code-hint'

/** How long an unlock made this way lasts. */
const UNLOCK_MINUTES = 30

export interface UnlockFor {
  /** An action the server accepts with an unlock (its route's step-up name). */
  action: string
  /** What the action acts on: the organization, the user, or "settings". */
  target: string
  /** The platform permission the action needs. */
  permission: string
  /** The reason filled in for this action and its object. */
  reason?: string
}

/** Whether a read-only session could unlock permission p from an action. */
export function useMayUnlock(permission: string): boolean {
  return adminMayUnlock(useAdminOrNull(), permission)
}

/**
 * The unlock part of a confirmation. `open` is the confirmation's open flag.
 * `run` unlocks the session and confirms the action, before the action is
 * sent; it answers false when the server refused, with the message under the
 * code field. Inert for a session that is already unlocked.
 */
export function useUnlockAndConfirm(open: boolean, unlockFor?: UnlockFor) {
  const { t } = useTranslation()
  const admin = useAdminOrNull()
  const wanted = !!unlockFor && adminMayUnlock(admin, unlockFor.permission)
  // Decided when the confirmation opens: the session turns unlocked half way
  // through a submit.
  const [state, setState] = useState({ open: false, needed: false })
  const [done, setDone] = useState(false)
  const [code, setCode] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [reason, setReason] = useState<string | null>(null)
  if (state.open !== open) {
    setState({ open, needed: open && wanted })
    setDone(false)
    setCode('')
    setError(null)
    setReason(null)
  }
  const needed = state.needed

  const { data: factors } = useConsoleFactors(needed)
  const codeAllowed = factors?.totp_allowed ?? true
  const optional = useStepUpCodeOptional()
  const catalog = usePlatformRoles(needed)
  const refresh = useRefreshAdminSession()

  // The smallest role of the administrator's own that holds the permission.
  const choices = admin ? elevationChoices(admin) : []
  const role =
    (catalog.data?.roles ?? [])
      .filter((r) => choices.includes(r.key) && r.permissions.includes(unlockFor?.permission ?? ''))
      .sort((a, b) => a.permissions.length - b.permissions.length)[0]?.key ?? choices[0]
  // Not before the roles are read: a wider role must not be picked by default.
  const rolesRead = !!catalog.data || !!catalog.error

  const ownReason = reason ?? unlockFor?.reason ?? ''

  const run = async (actionReason?: string): Promise<boolean> => {
    if (!needed || done) return true
    if (!unlockFor) return false
    setError(null)
    try {
      await adminElevate(
        role,
        UNLOCK_MINUTES,
        (actionReason ?? ownReason).trim(),
        codeAllowed ? code.trim() : '',
        { action: unlockFor.action, target: unlockFor.target }
      )
    } catch (e) {
      setError(stepUpErrorMessage(e, t))
      setCode('')
      return false
    }
    setDone(true)
    refresh()
    return true
  }

  return {
    /** This confirmation unlocks the session: render UnlockFields. */
    needed,
    /** The unlock happened; the action may still be retried. */
    done,
    codeAllowed,
    code,
    setCode: (v: string) => {
      setCode(v)
      setError(null)
    },
    optional,
    error,
    reason: ownReason,
    setReason,
    /** Ready to submit: a code (or a key can confirm) and the roles are read. */
    codeOk: done || (rolesRead && (!codeAllowed || stepUpCodeReady(code, optional))),
    run,
  }
}

export type UnlockAndConfirm = ReturnType<typeof useUnlockAndConfirm>

/**
 * The fields an unlocking confirmation adds. `withReason` for a confirmation
 * that has no reason of its own.
 */
export function UnlockFields({
  unlock,
  withReason = false,
}: {
  unlock: UnlockAndConfirm
  withReason?: boolean
}) {
  const { t } = useTranslation()
  const id = useId()
  if (!unlock.needed || unlock.done) return null
  const hint = t(
    'admin.unlockAndConfirm.hint',
    'This code unlocks editing for {n, plural, one {# minute} other {# minutes}} and confirms this action.',
    { n: UNLOCK_MINUTES }
  )
  return (
    <>
      {withReason && (
        <div className="space-y-1.5">
          <Label htmlFor={id}>{t('admin.confirm.reason', 'Reason')}</Label>
          <Textarea
            id={id}
            value={unlock.reason}
            onChange={(e) => unlock.setReason(e.target.value)}
            minLength={REASON_MIN}
            maxLength={REASON_MAX}
            rows={2}
            required
          />
          <p className="text-xs text-muted-foreground">
            {t(
              'admin.confirm.reasonHint',
              'At least {min} characters. Kept in the administrator audit log.',
              { min: REASON_MIN }
            )}
          </p>
        </div>
      )}
      {unlock.codeAllowed ? (
        <StepUpCodeField
          value={unlock.code}
          onChange={unlock.setCode}
          optional={unlock.optional}
          error={unlock.error}
          hint={hint}
        />
      ) : (
        <p className="text-sm text-muted-foreground" role={unlock.error ? 'alert' : undefined}>
          {unlock.error ??
            t(
              'admin.unlockAndConfirm.keyOnly',
              'Confirm with your security key or passkey: it unlocks editing for {n, plural, one {# minute} other {# minutes}} and confirms this action.',
              { n: UNLOCK_MINUTES }
            )}
        </p>
      )}
    </>
  )
}
