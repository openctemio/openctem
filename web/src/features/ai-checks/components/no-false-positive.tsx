'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { useCanMutate } from '@/lib/permissions'
import { groundLabel, kindLabel } from '../lib/kinds'
import type { AICheck } from '../types'

/** The two reasons an AI setting can change. */
const SETTINGS = new Set(['evidence_off', 'data_level'])

/**
 * Said before the start: the findings the AI can never call a false positive,
 * so that a night of "Cannot tell" surprises nobody. It stops nothing.
 */
export function NoFalsePositiveNote({ check }: { check: AICheck }) {
  const { t } = useTranslation()
  const canChange = useCanMutate('PUT /api/v1/organization/settings/ai')
  const rows = (check.estimate?.no_false_positive ?? []).filter((r) => r.findings > 0)
  if (rows.length === 0) return null
  const count = rows.reduce((sum, r) => sum + r.findings, 0)
  const toAsk = check.counts.total - check.counts.left_out - check.counts.answered
  // These are not asked at all: "Real" is no possible answer for them.
  const notAsked = rows.some((r) => r.reason === 'value_hidden')
  const helps = rows.some((r) => SETTINGS.has(r.reason))
  const all = helps
    ? t(
        'aiWork.noFalse.allSettings',
        'With the current settings the AI can only answer Real or Cannot tell.'
      )
    : t('aiWork.noFalse.all', 'Here the AI can only answer Real or Cannot tell.')

  return (
    <div
      className="space-y-2 rounded-lg border p-4 text-sm"
      role="status"
      data-testid="ai-check-no-false-positive"
    >
      <p className="font-medium">
        {count >= toAsk && !notAsked
          ? all
          : t(
              'aiWork.noFalse.some',
              'The AI cannot call {count, plural, one {# finding} other {# findings}} a false positive.',
              { count }
            )}
      </p>
      <ul className="text-muted-foreground space-y-1">
        {rows.map((r) => (
          <li key={`${r.kind} ${r.reason}`}>
            {r.findings >= r.of
              ? t('aiWork.noFalse.rowAll', '{kind}, all {count}: {reason}', {
                  kind: kindLabel(t, r.kind),
                  count: formatNumber(r.findings),
                  reason: groundLabel(t, r.reason),
                })
              : t('aiWork.noFalse.row', '{kind}, {count} of {of}: {reason}', {
                  kind: kindLabel(t, r.kind),
                  count: formatNumber(r.findings),
                  of: formatNumber(r.of),
                  reason: groundLabel(t, r.reason),
                })}
          </li>
        ))}
      </ul>
      {helps && (
        <p>
          {canChange ? (
            <Link href="/settings/ai" className="underline">
              {t('aiWork.noFalse.change', 'Change it in the AI settings')}
            </Link>
          ) : (
            t(
              'aiWork.noFalse.whoCan',
              'An administrator of the organization can change this in the AI settings.'
            )
          )}
        </p>
      )}
    </div>
  )
}
