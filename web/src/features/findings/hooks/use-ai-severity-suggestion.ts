'use client'

import { useCallback, useState } from 'react'
import { useTriageResult } from '@/features/ai-triage/api'
import { shownTriage } from '@/features/ai-triage/lib/last-answer'
import type { Severity } from '@/features/shared/types'

const KEPT_KEY = 'finding-ai-severity-kept'
const KEPT_MAX = 100

function readKept(): string[] {
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(KEPT_KEY) ?? '[]')
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

export interface AISeveritySuggestion {
  severity: Severity
  /** The viewer chose to keep the current severity (remembered in this browser). */
  kept: boolean
  keep: () => void
}

/**
 * The severity the last AI answer suggests, when it is not the one the finding
 * has. It changes nothing by itself. Reads the triage result the page already
 * loaded (same cache key, no further request).
 */
export function useAISeveritySuggestion(
  findingId: string | null,
  current: string
): AISeveritySuggestion | null {
  const { data } = useTriageResult(findingId)
  const { answer } = shownTriage(data)
  const [kept, setKept] = useState<string[]>(readKept)
  const answerId = answer?.id
  const keep = useCallback(() => {
    if (!answerId) return
    const next = [...readKept().filter((id) => id !== answerId), answerId].slice(-KEPT_MAX)
    setKept(next)
    try {
      window.localStorage.setItem(KEPT_KEY, JSON.stringify(next))
    } catch {
      // Storage may be off: the choice then lasts until the page is left.
    }
  }, [answerId])
  if (!answerId || !answer?.severityAssessment || answer.severityAssessment === current) return null
  return { severity: answer.severityAssessment, kept: kept.includes(answerId), keep }
}
