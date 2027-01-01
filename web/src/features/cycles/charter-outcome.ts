/**
 * Presentation helpers for the close-time charter evaluation
 * (`charter_evaluation` on a CTEM cycle). The API does the judging; these only
 * turn its numbers into readable text.
 */

import type { HealthState } from '@/lib/health-colors'
import type { useTranslation } from '@/context/i18n-provider'
import { formatPercent } from '@/lib/format-metric'
import type { CharterEvaluation, CriterionEvaluation, CriterionOutcome, CtemCharter } from './types'

export const OUTCOME_LABEL: Record<CriterionOutcome, string> = {
  met: 'Met',
  unmet: 'Unmet',
  not_measurable: 'Not measurable',
}

type Translate = ReturnType<typeof useTranslation>['t']

/** The verdict word in the person's language. */
export function outcomeLabel(outcome: CriterionOutcome, t: Translate): string {
  return t(`scoping.outcome.verdict.${outcome}`, OUTCOME_LABEL[outcome])
}

/**
 * Whether the cycle froze less than the whole organization into its scope.
 * Activation snapshots the assets of the charter's in-scope services, or every
 * asset when the charter names none, so a charter with services is narrower.
 * Only matters for an evaluation measured on the whole organization (one
 * stored before cycles measured their own scope).
 */
export function cycleScopeIsNarrower(charter: CtemCharter | null | undefined): boolean {
  return (charter?.in_scope_services ?? []).some((s) => s.trim() !== '')
}

/**
 * Whether the evaluation counted only the assets of the cycle's scope. Older
 * evaluations carry no `measured_on` and were measured on the whole
 * organization.
 */
export function measuredOnCycleScope(evaluation: CharterEvaluation | null | undefined): boolean {
  return evaluation?.measured_on === 'cycle_scope'
}

/** A criterion's verdict is computed by the platform, so it reads as a health state. */
export const OUTCOME_HEALTH: Record<CriterionOutcome, HealthState> = {
  met: 'ok',
  unmet: 'down',
  not_measurable: 'unknown',
}

const COMPARATOR_SYMBOL: Record<string, string> = {
  '<=': '≤',
  '<': '<',
  '>=': '≥',
  '>': '>',
  '=': '=',
}

const round = (v: number, digits = 2) => {
  const f = 10 ** digits
  return Math.round(v * f) / f
}

/** Formats a value in the metric's base unit (hours, count, percent, score). */
export function formatCriterionValue(value: number, unit?: string): string {
  switch (unit) {
    case 'hours':
      // Hours read badly past two days; switch to days there.
      if (Math.abs(value) >= 48) {
        const days = round(value / 24, 1)
        return `${days} ${days === 1 ? 'day' : 'days'}`
      }
      return `${round(value, 1)} h`
    case 'percent':
      // A target like 99.5% keeps its decimal; only a value that would round
      // to 0 or 100 without being it takes the shared form.
      if (!Number.isInteger(value) && [0, 100].includes(round(value, 1)))
        return formatPercent(value)
      return `${round(value, 1)}%`
    default:
      return `${round(value)}`
  }
}

/** "≤ 1 day" — the target as the API interpreted it. Empty when unparsed. */
export function formatThreshold(c: CriterionEvaluation): string {
  if (c.threshold === undefined || !c.comparator) return ''
  const symbol = COMPARATOR_SYMBOL[c.comparator] ?? c.comparator
  return `${symbol} ${formatCriterionValue(c.threshold, c.unit)}`
}

/** Reasons the platform gives about the scope itself, worded by the catalog. */
const SCOPE_REASON_KEYS: Record<string, string> = {
  'the cycle has no assets': 'scoping.outcome.noAssets',
  'measured on the whole organization, not on the services in this cycle':
    'scoping.outcome.organizationOnly',
}

/**
 * One-line explanation under a criterion: the measured value against the
 * interpreted target, or why it could not be measured.
 */
export function describeCriterion(c: CriterionEvaluation, t?: Translate): string {
  if (c.outcome === 'not_measurable' || c.actual === undefined) {
    if (c.reason) {
      const key = SCOPE_REASON_KEYS[c.reason]
      return key && t ? t(key, capitalize(c.reason)) : capitalize(c.reason)
    }
    return t ? t('scoping.outcome.notMeasured', 'Could not be measured') : 'Could not be measured'
  }
  const target = formatThreshold(c)
  const actual = formatCriterionValue(c.actual, c.unit)
  if (!t) return target ? `Measured ${actual}, target ${target}` : `Measured ${actual}`
  return target
    ? t('scoping.outcome.measuredTarget', 'Measured {actual}, target {target}', { actual, target })
    : t('scoping.outcome.measured', 'Measured {actual}', { actual })
}

/**
 * "2 of 3 measurable criteria met": the table cell / toast summary. With `t`
 * the text comes from the catalog; without it, English.
 */
export function summarizeEvaluation(
  ev: CharterEvaluation | undefined | null,
  t?: Translate
): string | null {
  if (!ev) return null
  const met = ev.met ?? 0
  const measurable = met + (ev.unmet ?? 0)
  if (measurable === 0) {
    if ((ev.criteria?.length ?? 0) === 0) return null
    return t ? t('scoping.cycle.noMeasurable', 'No measurable criteria') : 'No measurable criteria'
  }
  return t
    ? t('scoping.cycle.metOf', '{met} of {measurable} met', { met, measurable })
    : `${met} of ${measurable} met`
}

function capitalize(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1)
}
