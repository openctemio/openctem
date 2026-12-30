'use client'

import { ArrowLeft, Loader2 } from 'lucide-react'

import { EntryActions, EntryHeader, EntrySubmit } from '@/components/entry'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { breakLongWords, BreakText } from '@/features/shared/components/break-text'
import { KeyValueList } from '@/features/shared/components/text-layout'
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
      method="post"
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
      <KeyValueList
        items={[
          {
            key: 'address',
            label: t('auth.leave.address', 'Address'),
            value: (
              <bdi dir="ltr" className="font-medium">
                <BreakText>{page.host}</BreakText>
              </bdi>
            ),
          },
        ]}
      />
      <p className="text-body">
        {t(
          'auth.leave.warning',
          'Enter your password there only if this is where you normally sign in for work.'
        )}
      </p>
      <EntryActions>
        {/* A long address takes a second line: the button never cuts it. */}
        <EntrySubmit
          disabled={busy}
          className="h-auto min-h-control whitespace-normal py-1.5 max-md:h-auto max-md:min-h-control-touch"
        >
          {busy ? <Loader2 aria-hidden className="size-4 animate-spin" /> : null}
          <span className="min-w-0 break-words">
            {breakLongWords(t('auth.leave.continue', 'Continue to {host}', { host: page.host }))}
          </span>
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
