'use client'

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

/** Why status, severity and assignee are off on a finding another module manages (isTriageLocked). */
export function TriageLockedNote({ className }: { className?: string }) {
  const { t } = useTranslation()
  return (
    <span
      className={cn('text-xs text-muted-foreground', className)}
      data-slot="finding-triage-locked"
    >
      {t(
        'findings.properties.lockedHint',
        'Set in its campaign or by the person who reported it'
      )}
    </span>
  )
}
