'use client'

/**
 * Upgrade advice of one package version: which version fixes what is open in
 * the package, how much of it, and what stays open. "All" is only said when
 * the server says so (complete); the groups come from the server as they are.
 */

import { AlertTriangle } from 'lucide-react'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { SignalChip } from '@/components/ui/signal-chip'
import { useTranslation } from '@/context/i18n-provider'
import type { UpgradeAdvice as Advice } from '../api/types'

export function UpgradeAdvice({ advice }: { advice?: Advice }) {
  const { t } = useTranslation()
  if (!advice || advice.open === 0) return <EmptyCell />
  const { open, fixes } = advice

  let result = ''
  if (advice.version && advice.complete) {
    result =
      open === 1
        ? t('components.upgrade.fixesOnly', 'fixes the open vulnerability')
        : t(
            'components.upgrade.fixesAll',
            'fixes all {count, plural, one {# open vulnerability} other {# open vulnerabilities}}',
            {
              count: open,
            }
          )
  } else if (advice.version) {
    result = t(
      'components.upgrade.fixesPart',
      'fixes {fixes} of {count, plural, one {# open vulnerability} other {# open vulnerabilities}}',
      {
        fixes,
        count: open,
      }
    )
  }

  const rest: string[] = []
  if (advice.complete_version) {
    rest.push(
      t('components.upgrade.higher', '{version} fixes {fixes} of {count}', {
        version: advice.complete_version,
        fixes: advice.complete_fixes ?? 0,
        count: open,
      })
    )
  } else if (advice.other_version > 0) {
    // No higher version to name: say why these stay open.
    rest.push(
      t(
        'components.upgrade.otherVersion',
        '{count, plural, one {# is} other {# are}} fixed only in another version',
        { count: advice.other_version }
      )
    )
  }
  if (advice.no_known_fix === 1) {
    rest.push(t('components.upgrade.noFixOne', '1 has no known fix'))
  } else if (advice.no_known_fix > 1) {
    rest.push(
      t(
        'components.upgrade.noFixMany',
        '{count, plural, one {# has} other {# have}} no known fix',
        { count: advice.no_known_fix }
      )
    )
  }
  if (advice.not_comparable > 0) {
    rest.push(
      t('components.upgrade.notComparable', 'Fix published, version cannot be compared: {count}', {
        count: advice.not_comparable,
      })
    )
  }
  if (advice.only_older > 0) {
    rest.push(
      t(
        'components.upgrade.onlyOlder',
        'Known fixes are all older than the installed version: {count}',
        { count: advice.only_older }
      )
    )
  }

  return (
    <div className="min-w-0 space-y-0.5 whitespace-normal">
      {advice.version && (
        <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
          <code className="font-mono text-sm">{advice.version}</code>
          {advice.breaking && (
            <SignalChip
              icon={AlertTriangle}
              title={t('components.upgrade.breakingHint', 'Your code may need changes')}
            >
              {t('components.upgrade.breaking', 'Major version change')}
            </SignalChip>
          )}
          <span className="text-xs text-muted-foreground">{result}</span>
        </div>
      )}
      {rest.map((line) => (
        <p key={line} className="text-xs text-muted-foreground">
          {line}
        </p>
      ))}
    </div>
  )
}
