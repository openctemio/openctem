'use client'

/**
 * Shown where AI would be, to who is not on the list of who can use it: whom to
 * ask, or, for who may change the list, the way to put themselves on it.
 */
import { useState } from 'react'
import Link from '@/components/link'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import { useMyUserId } from '@/hooks/use-my-user-id'
import { getErrorMessage } from '@/lib/api/error-handler'
import { toDisplayText } from '@/lib/untrusted-text'
import { useChangeAccess, useOwnAccess } from '../api/use-ai-access'

export function NoAIAccess({ onGiven }: { onGiven?: () => void }) {
  const { t } = useTranslation()
  const { data } = useOwnAccess(true)
  const me = useMyUserId()
  const change = useChangeAccess()
  const [busy, setBusy] = useState(false)
  if (!data) return null

  const assign = async () => {
    if (!me || busy) return
    setBusy(true)
    try {
      await change({ role: 'use', entries: [{ kind: 'person', id: me }] })
      toast.success(t('aiAccess.you.given', 'You can use AI now'))
      onGiven?.()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('aiAccess.changeFailed', 'Could not change who can use AI'))
      )
    } finally {
      setBusy(false)
    }
  }
  const names = (data.ask ?? []).map((n) => toDisplayText(n, 100)).filter(Boolean)

  return (
    <EmptyState
      title={t('aiAccess.you.title', 'You cannot use AI yet')}
      description={
        data.can_change
          ? t('aiAccess.you.admin', 'You choose who can use AI here, yourself included.')
          : names.length > 0
            ? t('aiAccess.you.ask', 'Ask one of them for it: {names}.', { names: names.join(', ') })
            : t('aiAccess.you.askAdmin', 'Ask an administrator of your organization for it.')
      }
      action={
        data.can_change ? (
          <div className="flex flex-wrap items-center justify-center gap-2">
            <Button onClick={() => void assign()} disabled={busy || !me}>
              {t('aiAccess.you.assign', 'Assign to me')}
            </Button>
            <Button variant="outline" asChild>
              <Link href="/settings/ai/access">{t('aiAccess.title', 'Who can use AI')}</Link>
            </Button>
          </div>
        ) : undefined
      }
    />
  )
}
