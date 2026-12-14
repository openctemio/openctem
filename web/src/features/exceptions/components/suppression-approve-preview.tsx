'use client'

import { FindingTitleCell } from '@/features/findings/components/cells/finding-title-cell'
import { findingLocation } from '@/features/findings/lib/finding-location'
import { AlertTriangle, Info, Loader2 } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { useTranslation } from '@/context/i18n-provider'
import { useSuppressionPreview } from '../api/use-suppressions-api'
import { formatNumber } from '@/lib/app-locale'

/**
 * What approving a suppression rule does to existing findings: the open
 * findings it matches are closed with the rule's disposition. Shown in the
 * approve dialog; `ruleId` is passed only while the dialog is open.
 */
export function SuppressionApprovePreview({ ruleId }: { ruleId: string | undefined }) {
  const { t } = useTranslation()
  const { data, error, isLoading } = useSuppressionPreview(ruleId)

  if (isLoading) {
    return (
      <p className="text-muted-foreground flex items-center gap-2 text-sm" role="status">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
        {t(
          'confirm.suppression.previewLoading',
          'Counting the open findings this exception matches…'
        )}
      </p>
    )
  }

  if (error || !data) {
    return (
      <Alert variant="destructive">
        <AlertTriangle aria-hidden />
        <AlertDescription>
          {t(
            'confirm.suppression.previewError',
            'Could not count the open findings this exception matches. Approving still closes them.'
          )}
        </AlertDescription>
      </Alert>
    )
  }

  const count = data.matching_open_findings
  let text: string
  if (data.capped) {
    text = t(
      'confirm.suppression.previewCapped',
      'More than {limit} open findings match. This approval closes {limit} of them; the rest stay open.',
      { limit: formatNumber(data.limit) }
    )
  } else if (count === 0) {
    text = t(
      'confirm.suppression.previewNone',
      'No open findings match this exception now. It applies to new findings as they arrive.'
    )
  } else if (count === 1) {
    text = t('confirm.suppression.previewOne', 'This will close 1 open finding.')
  } else {
    text = t('confirm.suppression.previewMany', 'This will close {count} open findings.', {
      count: formatNumber(count),
    })
  }

  const sample = data.sample ?? []
  const hidden = Math.max(0, count - (data.in_scope_findings ?? 0))

  return (
    <div className="space-y-2">
      <Alert data-testid="suppression-approve-preview">
        <Info aria-hidden />
        <AlertDescription>{text}</AlertDescription>
      </Alert>
      {sample.length > 0 && (
        <div className="text-sm" data-testid="suppression-approve-sample">
          <p className="text-muted-foreground mb-1">
            {t(
              'confirm.suppression.previewSampleTitle',
              'Examples within your access ({shown} of {count})',
              {
                shown: formatNumber(sample.length),
                count: formatNumber(data.in_scope_findings),
              }
            )}
          </p>
          <ul
            className="divide-y rounded-md border"
            aria-label={t(
              'confirm.suppression.previewSampleAria',
              'Findings this exception matches within your access'
            )}
          >
            {sample.map((f) => (
              <li key={f.id} className="px-3 py-2">
                <FindingTitleCell
                  title={f.title}
                  target={
                    findingLocation({ asset: { name: f.asset_name }, file_path: f.file_path }).full
                  }
                  meta={
                    f.severity && (
                      <span className="text-muted-foreground text-xs">{f.severity}</span>
                    )
                  }
                />
              </li>
            ))}
          </ul>
        </div>
      )}
      {hidden > 0 && (
        <p className="text-muted-foreground text-xs" data-testid="suppression-approve-hidden">
          {t(
            'confirm.suppression.previewOutOfScope',
            '{count} matching findings are on assets outside your access and are not listed.',
            { count: formatNumber(hidden) }
          )}
        </p>
      )}
    </div>
  )
}
