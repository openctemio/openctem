'use client'

import { useRef, useState, useTransition } from 'react'
import Link from '@/components/link'
import { Building2, Loader2 } from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { EntryActions } from '@/components/entry'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingsSection } from '@/features/shared'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { useTranslation } from '@/context/i18n-provider'
import { selectTenantAction } from '@/features/auth/actions/local-auth-actions'
import { signOutOrSay } from '@/lib/sign-out'
import { useCancelDeletion } from '@/features/auth/hooks/use-cancel-deletion'
import { blockedReasonText } from '@/features/organization/lib/external-access'
import type { TenantMembership } from '@/lib/api/user-tenant-types'
import { getErrorMessage } from '@/lib/api/error-handler'
import { post } from '@/lib/api/client'
import { formatDateTime } from '@/lib/app-locale'
import { formatDateSafe } from '@/lib/format-date'
import { safeText } from '@/lib/api/error-message'
import { navigateAfterSessionChange } from '@/lib/session-navigation'

import { membershipStep, type MembershipRefusal } from '../lib/membership-step'
import { roleName } from '@/lib/role-key'

/** One organization or invitation: name and details, its actions at the end (under it on a phone). */
export const HUB_ROW =
  'flex flex-wrap items-center justify-between gap-x-4 gap-y-3 border-t border-border-subtle py-3.5 [&>:first-child]:min-w-0 [&>:first-child]:flex-[1_1_13rem]'

/**
 * The account's own memberships, each with its one next step. Opening one goes
 * through the organization's token exchange, so every rule of that
 * organization (two-factor, its own single sign-on, suspension) is checked by
 * the API there; this list only says what to do when it refuses. It shows the
 * person's own rows only: name, role and state, nothing of the organization.
 */
export function MembershipsCard({
  memberships,
  currentId,
  onChanged,
}: {
  memberships: TenantMembership[]
  /** The organization open in this browser, if any. */
  currentId: string | null
  /** Called after the person left one or cancelled a deletion: the list is read again. */
  onChanged?: () => void
}) {
  const { t } = useTranslation()
  const [busyId, setBusyId] = useState<string | null>(null)
  const [refusals, setRefusals] = useState<Record<string, MembershipRefusal>>({})
  const [, startTransition] = useTransition()
  const [toLeave, setToLeave] = useState<TenantMembership | null>(null)
  // The button that opened the dialog: focus goes back to it when the dialog closes.
  const leaveOpener = useRef<HTMLElement | null>(null)
  const [leaveError, setLeaveError] = useState<string | null>(null)

  // The account route: it works for an organization that cannot be opened
  // (two-factor not set up, suspended). The API refuses the only owner.
  const leave = async () => {
    if (!toLeave) return
    setLeaveError(null)
    try {
      await post(`/api/v1/me/memberships/${toLeave.id}/leave`)
      toast.success(t('account.orgs.left', 'You left {name}', { name: toLeave.name }))
      setToLeave(null)
      onChanged?.()
    } catch (err) {
      setLeaveError(
        getErrorMessage(err, t('account.orgs.leaveFailed', 'Could not leave the organization'))
      )
    }
  }

  const { busyId: cancellingId, cancel } = useCancelDeletion()
  const cancelDeletion = async (m: TenantMembership) => {
    const res = await cancel(m)
    const step = res.success ? null : membershipStep(res.code)
    setRefusals(({ [m.id]: _, ...rest }) => (step ? { ...rest, [m.id]: step } : rest))
    if (res.success) onChanged?.()
  }

  const open = (m: TenantMembership) => {
    if (m.id === currentId) {
      navigateAfterSessionChange('/')
      return
    }
    setBusyId(m.id)
    startTransition(async () => {
      const res = await selectTenantAction(m.id)
      setBusyId(null)
      if (res.success) {
        navigateAfterSessionChange('/', { replace: true })
        return
      }
      const step = membershipStep(res.code)
      if (step) {
        setRefusals((prev) => ({ ...prev, [m.id]: step }))
        return
      }
      if (res.code === 'SESSION_EXPIRED') {
        window.location.replace('/login')
        return
      }
      toast.error(
        safeText(res.error, t('account.orgs.openFailed', 'Could not open {name}', { name: m.name }))
      )
    })
  }

  return (
    <SettingsSection
      framed
      card
      id="memberships"
      title={t('account.orgs.membershipsTitle', 'Your organizations')}
    >
      <ul data-testid="account-memberships">
        {memberships.map((m) => {
          const refusal = refusals[m.id]
          const blocked = !!m.blocked_reason
          return (
            <li key={m.id} className={HUB_ROW}>
              <div className="flex min-w-0 items-center gap-3">
                <span className="bg-surface-sunken flex size-8 shrink-0 items-center justify-center rounded-sm">
                  <Building2 className="size-4" aria-hidden />
                </span>
                <div className="min-w-0">
                  <p className="text-body flex flex-wrap items-center gap-x-2 font-medium">
                    <span className="min-w-0 break-words">{m.name}</span>
                    {m.id === currentId && (
                      <Badge variant="secondary">{t('account.orgs.current', 'Open now')}</Badge>
                    )}
                  </p>
                  <p className="text-cap text-muted-foreground">
                    {roleName(t, m.role)}
                    {m.access_expires_at &&
                      `, ${t('account.orgs.accessEnds', 'access ends {date}', { date: formatDateSafe(m.access_expires_at) })}`}
                  </p>
                  {blocked && (
                    <p className="text-cap text-muted-foreground" data-testid="membership-blocked">
                      {t(
                        `account.orgs.blocked.${m.blocked_reason}`,
                        blockedReasonText(m.blocked_reason)
                      )}
                    </p>
                  )}
                  {m.deletion_due_at && (
                    <p className="text-cap text-muted-foreground">
                      {t('auth.pendingDeletion.due', 'Deleted on {date}', {
                        date: formatDateTime(new Date(m.deletion_due_at)),
                      })}
                    </p>
                  )}
                  {refusal && (
                    <p className="text-cap text-muted-foreground" role="status">
                      {refusal === 'two_factor_setup' &&
                        t(
                          'account.orgs.needsTwoFactor',
                          'This organization requires two-factor authentication. Set it up, then open the organization again.'
                        )}
                      {refusal === 'two_factor_sign_in' &&
                        t(
                          'account.orgs.needsTwoFactorSignIn',
                          'This organization requires a sign-in with your authenticator code. Sign in again to open it.'
                        )}
                      {refusal === 'sign_in_again' &&
                        t(
                          'account.orgs.needsFreshSignIn',
                          'Sign in again, then cancel the deletion.'
                        )}
                      {refusal === 'single_sign_on' &&
                        t(
                          'account.orgs.needsSso',
                          'This organization signs you in through its own single sign-on.'
                        )}
                    </p>
                  )}
                </div>
              </div>
              <EntryActions layout="row">
                {!blocked && (
                  <>
                    {refusal === 'two_factor_setup' && (
                      <Button asChild>
                        <Link href="/account/security#two-factor">
                          {t('account.orgs.setUpTwoFactor', 'Set up two-factor')}
                        </Link>
                      </Button>
                    )}
                    {refusal === 'two_factor_sign_in' && (
                      <Button onClick={() => void signOutOrSay('/login')}>
                        {t('account.orgs.signInAgain', 'Sign in again')}
                      </Button>
                    )}
                    {refusal === 'sign_in_again' && (
                      <Button
                        onClick={() =>
                          void signOutOrSay(`/login?org=${encodeURIComponent(m.slug)}`)
                        }
                      >
                        {t('account.orgs.signInAgain', 'Sign in again')}
                      </Button>
                    )}
                    {refusal === 'single_sign_on' && (
                      <Button
                        onClick={() =>
                          void signOutOrSay(`/login?org=${encodeURIComponent(m.slug)}`)
                        }
                      >
                        {t('account.orgs.signInSso', 'Sign in with single sign-on')}
                      </Button>
                    )}
                    {m.deletion_due_at && (
                      <Button
                        variant="outline"
                        onClick={() => void cancelDeletion(m)}
                        disabled={cancellingId !== null}
                      >
                        {cancellingId === m.id && (
                          <Loader2 className="size-4 animate-spin" aria-hidden />
                        )}
                        {t('auth.pendingDeletion.cancel', 'Cancel deletion')}
                      </Button>
                    )}
                    {/* "Open now" already says so: no button for the open one. */}
                    {m.id !== currentId && !m.deletion_due_at && (
                      <Button variant="outline" onClick={() => open(m)} disabled={busyId !== null}>
                        {busyId === m.id && <Loader2 className="size-4 animate-spin" aria-hidden />}
                        {t('account.orgs.open', 'Open')}
                      </Button>
                    )}
                  </>
                )}
                <Button
                  variant="outline"
                  aria-label={t('account.orgs.leaveNamed', 'Leave {name}', { name: m.name })}
                  onClick={(e) => {
                    leaveOpener.current = e.currentTarget
                    setLeaveError(null)
                    setToLeave(m)
                  }}
                >
                  {t('account.orgs.leave', 'Leave')}
                </Button>
              </EntryActions>
            </li>
          )
        })}
      </ul>
      <ConfirmDialog
        open={!!toLeave}
        onOpenChange={(o) => {
          if (!o) {
            setToLeave(null)
            setLeaveError(null)
            // After the dialog's own focus handling has run.
            setTimeout(() => leaveOpener.current?.focus(), 0)
          }
        }}
        title={t('account.orgs.leaveTitle', 'Leave {name}?', { name: toLeave?.name ?? '' })}
        desc={t(
          'account.orgs.leaveDesc',
          'Your access ends now and your API keys for it are revoked.'
        )}
        confirmText={t('account.orgs.leave', 'Leave')}
        cancelBtnText={leaveError ? t('common.close', 'Close') : t('common.cancel', 'Cancel')}
        destructive
        handleConfirm={leave}
        // After a refusal the same click would be refused again: only Close is left.
        disabled={!!leaveError}
        className="sm:max-w-sm"
      >
        <FieldError id="leave-error" error={leaveError} />
      </ConfirmDialog>
    </SettingsSection>
  )
}
