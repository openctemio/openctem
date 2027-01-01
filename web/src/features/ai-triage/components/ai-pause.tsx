'use client'

import { useState } from 'react'
import { PauseCircle } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { NoticeRow } from '@/features/shared/components/notice-row'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useFormatList } from '@/lib/format-list'
import { useCanMutate } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { pauseAI, useAIQueue } from '../api/use-ai-queue'

function useSetPaused() {
  const { t } = useTranslation()
  const { mutate } = useAIQueue(true)
  const [busy, setBusy] = useState(false)
  const set = async (paused: boolean) => {
    setBusy(true)
    try {
      await mutate(await pauseAI(paused), { revalidate: false })
      toast.success(
        paused
          ? t('settings.ai.pause.paused', 'AI is paused')
          : t('settings.ai.pause.resumed', 'AI works again')
      )
    } catch (err) {
      toast.error(getErrorMessage(err))
      void mutate()
    } finally {
      setBusy(false)
    }
  }
  return { set, busy }
}

/** Stops new AI work in one press: no question, no code. */
export function AIPauseButton() {
  const { t } = useTranslation()
  const mayPause = useCanMutate('PUT /api/v1/organization/settings/ai/queue')
  const { data } = useAIQueue(true)
  const { set, busy } = useSetPaused()
  if (!mayPause || !data || data.paused) return null
  return (
    <Button variant="outline" disabled={busy} onClick={() => void set(true)}>
      <PauseCircle aria-hidden />
      {t('settings.ai.pause.action', 'Pause AI')}
    </Button>
  )
}

/** While AI is paused: since when, what still goes on, and who can resume it. */
export function AIPausedNotice() {
  const { t } = useTranslation()
  const formatList = useFormatList()
  const { data } = useAIQueue(true)
  const { set, busy } = useSetPaused()
  if (!data?.paused) return null
  const names = (data.ask ?? []).map((n) => toDisplayText(n, 100)).filter(Boolean)
  return (
    <NoticeRow
      tone="warning"
      title={t('settings.ai.pause.paused', 'AI is paused')}
      action={
        data.may_continue ? (
          <Button variant="outline" size="sm" disabled={busy} onClick={() => void set(false)}>
            {t('settings.ai.pause.resume', 'Resume AI')}
          </Button>
        ) : undefined
      }
    >
      <p>
        {t(
          'settings.ai.pause.what',
          'No new work on findings starts; what has started ends. The assistant still answers until it is turned off.'
        )}
      </p>
      {!data.may_continue && (
        <p>
          {names.length > 0
            ? t('settings.ai.pause.ask', 'These people can resume it: {names}.', {
                names: formatList(names),
              })
            : t('settings.ai.pause.askAdmin', 'An owner or administrator can resume it.')}
        </p>
      )}
      <RelativeTime date={data.paused_at} past className="text-xs text-muted-foreground" />
    </NoticeRow>
  )
}
