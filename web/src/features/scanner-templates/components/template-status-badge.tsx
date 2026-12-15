import {
  Archive,
  CheckCircle,
  CircleHelp,
  FileWarning,
  XCircle,
  type LucideIcon,
} from 'lucide-react'
import { ToneChip, type Tone } from '@/components/ui/tone-chip'
import { useTranslation } from '@/context/i18n-provider'
import {
  TEMPLATE_STATUS_DISPLAY_NAMES,
  type TemplateStatus,
} from '@/lib/api/scanner-template-types'

const KNOWN: Record<TemplateStatus, { icon: LucideIcon; tone: Tone }> = {
  active: { icon: CheckCircle, tone: 'neutral' },
  pending_review: { icon: FileWarning, tone: 'neutral' },
  deprecated: { icon: Archive, tone: 'neutral' },
  // Only a revoked template is a problem worth colour; the icon carries the rest.
  revoked: { icon: XCircle, tone: 'danger' },
}

function isKnown(status: unknown): status is TemplateStatus {
  return typeof status === 'string' && Object.prototype.hasOwnProperty.call(KNOWN, status)
}

/**
 * A template's status. The API can send no status (the column allows null) or
 * one this build does not know yet: both read "Unknown" with a neutral icon
 * instead of failing the whole list.
 */
export function TemplateStatusBadge({ status }: { status?: string | null }) {
  const { t } = useTranslation()
  if (!isKnown(status)) {
    return (
      <ToneChip
        tone="quiet"
        dashed
        icon={CircleHelp}
        value={typeof status === 'string' ? status : undefined}
        label={t('scans.templates.status.unknown', 'Unknown')}
      />
    )
  }
  const { icon, tone } = KNOWN[status]
  return (
    <ToneChip
      tone={tone}
      icon={icon}
      value={status}
      label={t(`scans.templates.status.${status}`, TEMPLATE_STATUS_DISPLAY_NAMES[status])}
    />
  )
}
