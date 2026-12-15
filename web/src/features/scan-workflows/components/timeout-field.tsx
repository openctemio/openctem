'use client'

import { useId, useState } from 'react'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { formatDuration } from '@/lib/format-metric'
import { cn } from '@/lib/utils'
import { parseDurationSeconds } from '../lib/duration-input'

/** The timeout in seconds as a short duration ("1h", "1h 30m", "45s"). */
export function formatTimeout(seconds: number): string {
  return formatDuration(seconds, { from: 's', parts: 2 })
}

interface TimeoutFieldProps {
  seconds: number
  min: number
  max: number
  onCommit: (seconds: number) => void
  ariaLabel?: string
  id?: string
  disabled?: boolean
  className?: string
}

/**
 * The one step timeout editor (the node on the canvas and the side panel
 * share it). It shows the duration ("1h") and accepts what it shows ("2h",
 * "90m", "1h 30m", a bare number of seconds). The value is read when the
 * field is left or Enter is pressed, never per keystroke: a half-typed
 * number is not a timeout, and the draft never saves one. A text that is not
 * a duration, or is outside the allowed range, says so and keeps the old
 * value.
 */
export function TimeoutField({
  seconds,
  min,
  max,
  onCommit,
  ariaLabel,
  id,
  disabled,
  className,
}: TimeoutFieldProps) {
  const { t } = useTranslation()
  const errorId = useId()
  const [draft, setDraft] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const commit = () => {
    if (draft === null) return
    const value = parseDurationSeconds(draft)
    if (value === null) {
      setError(t('workflowStages.inspector.timeoutNotDuration'))
    } else if (value < min || value > max) {
      setError(
        t('workflowStages.inspector.timeoutRange', undefined, {
          min: formatTimeout(min),
          max: formatTimeout(max),
        })
      )
    } else {
      setError(null)
      if (value !== seconds) onCommit(value)
    }
    setDraft(null)
  }

  return (
    <div className="min-w-0 flex-1">
      <Input
        id={id}
        type="text"
        value={draft ?? formatTimeout(seconds)}
        disabled={disabled}
        aria-label={ariaLabel}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? errorId : undefined}
        onFocus={(e) => {
          setDraft(formatTimeout(seconds))
          e.currentTarget.select()
        }}
        onChange={(e) => {
          setDraft(e.target.value)
          setError(null)
        }}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === 'Enter') {
            e.preventDefault()
            commit()
          } else if (e.key === 'Escape') {
            setDraft(null)
            setError(null)
          }
        }}
        className={cn('tabular-nums', className)}
      />
      {error && (
        <p id={errorId} role="alert" className="mt-0.5 text-xs text-destructive">
          {error}
        </p>
      )}
    </div>
  )
}
