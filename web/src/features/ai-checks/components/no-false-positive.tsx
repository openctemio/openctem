'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { useCanMutate } from '@/lib/permissions'
import { noFalsePositive, type MissingSetting } from '../lib/check-view'
import { groundLabel, kindLabel } from '../lib/kinds'
import type { AICheck } from '../types'

/** Where each setting is, by the names that page gives them. */
const PLACE: Record<
  MissingSetting,
  { href: string; name: [string, string]; level?: [string, string]; tab: [string, string] }
> = {
  data_level: {
    href: '/settings/ai?tab=use-cases',
    name: ['settings.ai.useCases.ceiling', 'Most sensitive data sent'],
    level: ['settings.ai.useCases.class.restricted', 'Restricted'],
    tab: ['settings.ai.tabs.useCases', 'Use cases'],
  },
  evidence_off: {
    href: '/settings/ai?tab=limits',
    name: ['settings.ai.evidence.label', 'Send what scanners recorded'],
    tab: ['settings.ai.tabs.limits', 'Limits and data'],
  },
}

/**
 * Said before the start: the findings the AI can never call a false positive,
 * so that a night of "Cannot tell" surprises nobody. It stops nothing.
 */
export function NoFalsePositiveNote({ check }: { check: AICheck }) {
  const { t } = useTranslation()
  const canChange = useCanMutate('PUT /api/v1/organization/settings/ai')
  const { rows, every, missing, blocked } = noFalsePositive(check)
  if (rows.length === 0) return null
  const count = rows.reduce((sum, r) => sum + r.findings, 0)
  // These are not asked at all: "Real" is no possible answer for them.
  const notAsked = rows.some((r) => r.reason === 'value_hidden')

  return (
    <div
      className="space-y-2 rounded-lg border p-4 text-sm"
      role="status"
      data-testid="ai-check-no-false-positive"
    >
      <p className="font-medium">
        {blocked
          ? t('aiWork.noFalse.blocked', 'A trial will not help yet.')
          : every && !notAsked
            ? t('aiWork.noFalse.all', 'Here the AI can only answer Real or Cannot tell.')
            : t(
                'aiWork.noFalse.some',
                'The AI cannot call {count, plural, one {# finding} other {# findings}} a false positive.',
                { count }
              )}
      </p>
      {blocked && (
        <p>
          {t(
            'aiWork.noFalse.blockedWhy',
            'With these settings the AI cannot call any of them a false positive.'
          )}
        </p>
      )}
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
      {missing.length > 0 && (
        <div className="space-y-1">
          <p>{t('aiWork.noFalse.change', 'To change that in the AI settings:')}</p>
          <ul className="space-y-1">
            {missing.map((m) => {
              const { href, name, level, tab } = PLACE[m]
              const text = level ? `${t(...name)}: ${t(...level)}` : t(...name)
              return (
                <li key={m}>
                  {canChange ? (
                    <Link href={href} className="font-medium underline">
                      {text}
                    </Link>
                  ) : (
                    <span className="font-medium">{text}</span>
                  )}{' '}
                  {t('aiWork.noFalse.onTab', '(tab {tab})', { tab: t(...tab) })}
                </li>
              )
            })}
          </ul>
          {!canChange && (
            <p>
              {t(
                'aiWork.noFalse.whoCan',
                'An administrator of the organization can change this in the AI settings.'
              )}
            </p>
          )}
        </div>
      )}
    </div>
  )
}
