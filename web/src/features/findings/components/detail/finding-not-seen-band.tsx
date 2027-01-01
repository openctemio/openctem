'use client'

/**
 * A known exploited or P0 finding that later checks no longer report asks for
 * a retest. The finding keeps its priority and stays in the work lists. The
 * button is the page's "Retest now" (findings:verify, and only where a retest
 * can run; the API decides).
 */

import { useState } from 'react'
import { EyeOff } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { DetailCallout } from '@/features/shared/components/detail-sheet'
import { formatCalendarDate } from '@/lib/format-metric'
import { notSeenSince, retestIsUrgent } from '../../lib/not-seen'
import type { FindingDetail } from '../../types'
import { retestButtonText, useRetestControl } from './finding-retest'

export function FindingNotSeenBand({ finding }: { finding: FindingDetail }) {
  const { t, locale } = useTranslation()
  const { hasPermission } = usePermissions()
  const since = notSeenSince(finding)
  if (!since || !retestIsUrgent(finding)) return null
  const date = formatCalendarDate(since, locale)
  return (
    <DetailCallout
      tone="warning"
      icon={EyeOff}
      label={t('findings.notSeen.aria', 'Not seen in later checks')}
      title={
        finding.isInKev
          ? t('findings.notSeen.kevTitle', 'Known exploited, and not seen since {date}', { date })
          : t('findings.notSeen.p0Title', 'Priority P0, and not seen since {date}', { date })
      }
      actions={
        hasPermission('findings:verify') ? <RetestButton findingId={finding.id} /> : undefined
      }
    >
      {t(
        'findings.notSeen.hint',
        'This does not mean it is fixed: check the software or ask for a retest.'
      )}
    </DetailCallout>
  )
}

function RetestButton({ findingId }: { findingId: string }) {
  const { t } = useTranslation()
  const retest = useRetestControl(findingId)
  const [open, setOpen] = useState(false)
  if (!retest.retestable) return null
  const { label } = retestButtonText(t, retest.strategy, retest.check?.template_name, undefined)
  return (
    <>
      <Button size="sm" variant="outline" disabled={retest.busy} onClick={() => setOpen(true)}>
        {label}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={t('findings.notSeen.confirmTitle', 'Retest this finding now?')}
        desc={t(
          'findings.notSeen.confirmDesc',
          "A check sends requests to the finding's target now. Its result is recorded on the finding."
        )}
        confirmText={label}
        handleConfirm={() => {
          setOpen(false)
          void retest.request('default')
        }}
      />
    </>
  )
}
