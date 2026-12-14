'use client'

import { useTranslation } from '@/context/i18n-provider'
import { useRef, useCallback } from 'react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { ChevronDown, Loader2, Shield, Check } from 'lucide-react'
import { SEVERITY_CONFIG } from '../types'
import type { Severity } from '@/features/shared/types'
import { cn } from '@/lib/utils'
import { triageButtonSize, triageControlClass, type TriageControlSize } from './triage-control-size'
import { knownCvss } from '@/lib/scores'

/** The severity name in the active language; `none` has no shared key. */
function severityLabel(
  t: (key: string, fallback?: string) => string,
  severity: Severity,
  label: string
): string {
  return severity === 'none'
    ? t('findings.severitySelect.none', label)
    : t(`severity.${severity}`, label)
}

interface SeveritySelectProps {
  /** Current severity value */
  value: Severity
  /** Called when severity changes */
  onChange: (severity: Severity) => void
  /** Whether the select is disabled or loading */
  disabled?: boolean
  /** Show loading spinner */
  loading?: boolean
  /** `sm` (default) the kit's small control; `compact` a table cell's chip. */
  size?: TriageControlSize
  /**
   * The finding's own CVSS base score, shown named ("CVSS 8.0") so the level
   * and the number never read as one value. Not the score of the finding's
   * CVE: that belongs with the CVE, not beside this finding's severity.
   */
  cvss?: number
  /** Show check mark for current selection */
  showCheck?: boolean
  /** Show shield icon */
  showIcon?: boolean
}

export function SeveritySelect({
  value,
  onChange,
  disabled = false,
  loading = false,
  size = 'sm',
  cvss,
  showCheck = false,
  showIcon = true,
}: SeveritySelectProps) {
  const { t } = useTranslation()
  const currentConfig = SEVERITY_CONFIG[value]
  const own = knownCvss(cvss)
  const isProcessingRef = useRef(false)

  // Debounced onChange to prevent race conditions
  const handleChange = useCallback(
    (severity: Severity) => {
      if (isProcessingRef.current || loading || disabled) return
      isProcessingRef.current = true
      onChange(severity)
      setTimeout(() => {
        isProcessingRef.current = false
      }, 500)
    },
    [onChange, loading, disabled]
  )

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="outline"
          size={triageButtonSize(size)}
          className={cn(
            triageControlClass(size),
            currentConfig.bgColor,
            currentConfig.textColor,
            'border-0 hover:opacity-80'
          )}
          disabled={disabled || loading}
        >
          {loading ? (
            <Loader2 className="me-1 h-3 w-3 animate-spin" />
          ) : showIcon ? (
            <Shield className="me-1 h-3 w-3" />
          ) : null}
          {severityLabel(t, value, currentConfig.label)}
          {own !== undefined && (
            <span className="ms-1 text-meta font-normal tabular-nums" data-testid="severity-cvss">
              {t('findings.severitySelect.cvss', 'CVSS {score}', { score: own.toFixed(1) })}
            </span>
          )}
          {!disabled && <ChevronDown className="ms-1 h-3 w-3" />}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent>
        {(Object.keys(SEVERITY_CONFIG) as Severity[]).map((severity) => {
          const config = SEVERITY_CONFIG[severity]
          return (
            <DropdownMenuItem
              key={severity}
              onClick={() => handleChange(severity)}
              className="flex items-center gap-2"
              disabled={disabled || loading}
            >
              <div className={`h-2 w-2 rounded-full ${config.bgColor.replace('/20', '')}`} />
              {severityLabel(t, severity, config.label)}
              <span className="text-muted-foreground ms-auto text-xs">{config.cvssRange}</span>
              {showCheck && severity === value && <Check className="ms-1 h-3 w-3" />}
            </DropdownMenuItem>
          )
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
