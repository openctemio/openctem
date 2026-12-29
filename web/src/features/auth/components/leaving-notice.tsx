'use client'

import { ArrowLeft, Loader2 } from 'lucide-react'

import { EntryActions, EntryHeader, EntrySubmit } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import type { SSOLeavingPage } from '@/features/sso/types/sso.types'
import { isolateText } from '@/lib/isolate-text'

export interface LeavingNoticeProps {
  page: SSOLeavingPage
  busy: boolean
  /** The person came from an invitation: Back goes there. */
  invitation?: boolean
  onContinue: () => void
  onBack: () => void
}

/**
 * Shown before the browser goes to a sign-in page an organization entered
 * itself: who chose it and where it is. The API decides when, and gives both.
 */
export function LeavingNotice({ page, busy, invitation, onContinue, onBack }: LeavingNoticeProps) {
  const { t } = useTranslation()
  return (
    <form
      className="flex flex-col gap-3.5"
      onSubmit={(e) => {
        e.preventDefault()
        if (!busy) onContinue()
      }}
    >
      <EntryHeader
        title={t('auth.leave.title', 'You are leaving {product}')}
        description={
          page.organization
            ? t(
                'auth.leave.body',
                '{organization} chose this sign-in page. {product} does not run it.',
                { organization: isolateText(page.organization) }
              )
            : t(
                'auth.leave.bodyUnnamed',
                'An organization chose this sign-in page. {product} does not run it.'
              )
        }
      />
      <dl className="flex flex-col gap-1">
        <dt className="text-dense text-muted-foreground">{t('auth.leave.address', 'Address')}</dt>
        <dd className="text-body font-medium break-all">
          <bdi dir="ltr">{page.host}</bdi>
        </dd>
      </dl>
      <p className="text-body">
        {t(
          'auth.leave.warning',
          'Enter your password there only if this is where you normally sign in for work.'
        )}
      </p>
      <EntryActions>
        <EntrySubmit disabled={busy}>
          {busy ? <Loader2 aria-hidden className="size-4 animate-spin" /> : null}
          {t('auth.leave.continue', 'Continue to {host}', { host: page.host })}
        </EntrySubmit>
        <Button type="button" variant="outline" onClick={onBack}>
          <ArrowLeft aria-hidden className="size-4 rtl:rotate-180" />
          {invitation
            ? t('auth.leave.backToInvitation', 'Back to the invitation')
            : t('auth.common.backToSignIn', 'Back to sign in')}
        </Button>
      </EntryActions>
    </form>
  )
}
