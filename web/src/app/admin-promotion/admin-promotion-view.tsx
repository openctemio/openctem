'use client'

import { useEffect, useState, type FormEvent } from 'react'
import { Loader2 } from 'lucide-react'

import Link from '@/components/link'
import {
  EntryActions,
  EntryBackLink,
  EntryBanner,
  EntryCard,
  EntryHeader,
  EntryLinkProblem,
  EntryNote,
} from '@/components/entry'
import { Button } from '@/components/ui/button'
import { TOTP_CODE_LENGTH, VerificationCodeInput } from '@/components/security'
import { useTranslation } from '@/context/i18n-provider'
import { ApiClientError } from '@/lib/api/error-handler'
import {
  acceptAdminPromotion,
  declineAdminPromotion,
  useAdminPromotion,
  type AdminPromotionPending,
} from '@/features/account/api/use-admin-promotion'
import {
  ADMIN_PROMOTION_PAGE,
  clearAdminPromotionToken,
  takeAdminPromotionToken,
} from '@/features/account/lib/admin-promotion-token'

type Translate = ReturnType<typeof useTranslation>['t']

const ROLE_FALLBACK: Record<AdminPromotionPending['role'], string> = {
  super_admin: 'Platform owner',
  ops_admin: 'Platform admin',
  readonly: 'Read-only',
}

export function adminPromotionRole(role: AdminPromotionPending['role'], t: Translate): string {
  return t(`account.adminPromotion.role.${role}`, ROLE_FALLBACK[role] ?? role)
}

type Done = 'accepted' | 'declined' | null

/**
 * The answer to a request to become a platform administrator. Without a
 * session it keeps the token and offers to sign in; signed in, it shows the
 * request and asks for a fresh code from the account's own authenticator app
 * to accept. A token that is not this account's, used, withdrawn or expired is
 * one answer: the link does not work.
 */
export function AdminPromotionView({ hasSession }: { hasSession: boolean }) {
  const { t } = useTranslation()
  const [token, setToken] = useState<string | undefined>(undefined)
  const [ready, setReady] = useState(false)
  useEffect(() => {
    setToken(takeAdminPromotionToken())
    setReady(true)
  }, [])
  const { pending, isLoading } = useAdminPromotion(hasSession && ready && !!token)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState<Done>(null)
  const [dead, setDead] = useState(false)

  if (!ready) return null

  if (!hasSession) {
    return (
      <EntryCard>
        <EntryHeader
          title={t('account.adminPromotion.title', 'Become a platform administrator')}
          description={t(
            'account.adminPromotion.signInFirst',
            'Sign in to the account this email was sent to, then come back to this page to answer.'
          )}
        />
        <EntryActions>
          <Button asChild>
            <Link href={`/login?returnTo=${encodeURIComponent(ADMIN_PROMOTION_PAGE)}`}>
              {t('account.adminPromotion.signIn', 'Sign in')}
            </Link>
          </Button>
        </EntryActions>
      </EntryCard>
    )
  }

  if (done) {
    return (
      <EntryCard>
        <EntryHeader
          title={
            done === 'accepted'
              ? t('account.adminPromotion.acceptedTitle', 'You accepted')
              : t('account.adminPromotion.declinedTitle', 'You declined')
          }
          description={
            done === 'accepted'
              ? t(
                  'account.adminPromotion.acceptedBody',
                  'Sign in to the admin console with this account. The first time, you set up a separate code for the console and also enter a code from this account.'
                )
              : t(
                  'account.adminPromotion.declinedBody',
                  'Nothing changed. The administrators were told.'
                )
          }
        />
        <EntryActions>
          <EntryBackLink to="app" />
        </EntryActions>
      </EntryCard>
    )
  }

  if (!token || dead || (!isLoading && !pending)) {
    return (
      <EntryLinkProblem
        exit="app"
        title={t('account.adminPromotion.linkProblemTitle', 'This link does not work')}
        description={t(
          'account.adminPromotion.linkProblem',
          'It was already used, withdrawn or has expired, or it was sent to another account. Ask the administrator to send a new one.'
        )}
      />
    )
  }

  if (isLoading || !pending) {
    return (
      <EntryCard aria-busy>
        <Loader2 className="mx-auto size-5 animate-spin" aria-hidden />
      </EntryCard>
    )
  }

  const fail = (err: unknown) => {
    if (err instanceof ApiClientError && err.statusCode === 404) {
      clearAdminPromotionToken()
      setDead(true)
      return
    }
    setError(
      err instanceof ApiClientError
        ? err.message
        : t('account.adminPromotion.failed', 'Something went wrong. Try again.')
    )
  }

  const accept = async (value: string) => {
    if (value.length !== TOTP_CODE_LENGTH || busy) return
    setBusy(true)
    setError(null)
    try {
      await acceptAdminPromotion(token, value)
      clearAdminPromotionToken()
      setDone('accepted')
    } catch (err) {
      setCode('')
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  const decline = async () => {
    setBusy(true)
    setError(null)
    try {
      await declineAdminPromotion(token)
      clearAdminPromotionToken()
      setDone('declined')
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void accept(code)
  }

  return (
    <EntryCard>
      <form method="post" noValidate onSubmit={submit} className="flex flex-col gap-3.5">
        <EntryHeader
          title={t('account.adminPromotion.title', 'Become a platform administrator')}
          description={
            pending.requested_by_email
              ? t(
                  'account.adminPromotion.askedBy',
                  '{who} asked to make this account a {role} of this platform.',
                  { who: pending.requested_by_email, role: adminPromotionRole(pending.role, t) }
                )
              : t(
                  'account.adminPromotion.asked',
                  'You were asked to make this account a {role} of this platform.',
                  { role: adminPromotionRole(pending.role, t) }
                )
          }
        />
        <EntryBanner tone="info" role="note">
          {t(
            'account.adminPromotion.what',
            'You keep this account and your organizations. Every admin console sign-in with it alerts all administrators.'
          )}
        </EntryBanner>
        <VerificationCodeInput
          id="admin-promotion-code"
          label={t('components.verificationCode.label', 'Code from your authenticator app')}
          value={code}
          onChange={setCode}
          onComplete={(c) => void accept(c)}
          disabled={busy}
          error={error}
          required
          autoFocus
        />
        <EntryActions layout="row">
          <Button type="button" variant="outline" disabled={busy} onClick={() => void decline()}>
            {t('account.adminPromotion.decline', 'Decline')}
          </Button>
          <Button type="submit" disabled={busy || code.length !== TOTP_CODE_LENGTH}>
            {busy && <Loader2 className="me-2 size-4 animate-spin" />}
            {t('account.adminPromotion.accept', 'Accept')}
          </Button>
        </EntryActions>
        <EntryNote>
          {t(
            'account.adminPromotion.notYou',
            'Did not expect this? Decline, and tell your security team.'
          )}
        </EntryNote>
      </form>
    </EntryCard>
  )
}
