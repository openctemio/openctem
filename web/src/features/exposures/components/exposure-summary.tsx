'use client'

/**
 * The one-line description of an exposure, in the viewer's language, and the
 * severity cell that shows when an analyst changed the severity. Both render
 * scan output as text only.
 */

import type { ReactNode } from 'react'
import { HintText } from '@/components/ui/hint-text'
import { SeverityBadge } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { SEVERITY_LABELS } from '@/lib/severity'
import type { ExposureEvent } from '@/lib/api/exposure-types'
import { exposureSummaryText } from '../lib/summary'

/**
 * The summary sentence, or the description when the API had no sentence.
 * `inline`: a table cell of its own (one line, the whole sentence as the
 * tooltip, a dash when there is none).
 */
export function ExposureSummaryLine({
  exposure,
  inline = false,
}: {
  exposure: ExposureEvent
  inline?: boolean
}) {
  const { t } = useTranslation()
  const text = exposureSummaryText(exposure, t) || exposure.description || ''
  if (inline) {
    return text ? (
      <span className="block truncate text-muted-foreground" title={text}>
        {text}
      </span>
    ) : (
      <span className="text-muted-foreground">—</span>
    )
  }
  if (!text) return null
  return <p className="line-clamp-1 text-xs text-muted-foreground">{text}</p>
}

/**
 * The effective severity, with a note when it is an analyst's decision.
 * `inline`: the note is a short mark beside the badge (a one-line table row);
 * its tooltip says what it was changed from and why.
 */
export function ExposureSeverityCell({
  exposure,
  inline = false,
  control = (badge) => badge,
}: {
  exposure: ExposureEvent
  inline?: boolean
  /** Makes the badge a button; the hint under it is a button of its own. */
  control?: (badge: ReactNode) => ReactNode
}) {
  const { t } = useTranslation()
  const o = exposure.severity_override
  const badge = control(<SeverityBadge severity={exposure.severity} />)
  if (!o) return badge
  const reported = t(`severity.${o.reported_severity}`, SEVERITY_LABELS[o.reported_severity])
  const changed = t('exposures.severity.changedFrom', 'Changed from {severity}', {
    severity: reported,
  })
  if (inline) {
    return (
      <span className="flex items-center gap-1.5 whitespace-nowrap">
        {badge}
        <HintText
          className="text-xs text-muted-foreground"
          aria-label={`${changed}. ${o.reason}`}
          hint={
            <>
              <p className="font-medium">{changed}</p>
              <p>{o.reason}</p>
            </>
          }
        >
          {t('exposures.severity.changedShort', 'Changed')}
        </HintText>
      </span>
    )
  }
  return (
    <div className="flex flex-col items-start gap-0.5">
      {badge}
      <HintText className="text-xs text-muted-foreground" hint={o.reason} srHint={o.reason}>
        {changed}
      </HintText>
    </div>
  )
}
