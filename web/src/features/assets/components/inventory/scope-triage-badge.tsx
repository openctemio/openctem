'use client'

/**
 * A list row's scope standing (research/124, RFC-054 §15) from the row's
 * triage: the active-scan gate's own answer for the asset, so the badge
 * never disagrees with a scan, and the scope engine's answer
 * (`scopeStatus`), so "In scope" is said only when a scope entry covers it. A short word in the attention tones
 * (research/266), with an icon per kind of answer and the full reason in the
 * tooltip; a discovered asset that no entry covers reads "Not in scope", and
 * the tooltip says it gets passive checks only.
 */

import {
  Ban,
  CircleCheck,
  CircleDashed,
  Lock,
  MinusCircle,
  Network,
  type LucideIcon,
} from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { ToneChip, type Tone } from '@/components/ui/tone-chip'
import { scopeRefusalLabel, scopeRefusalMessage } from '@/features/scope/lib/scope-codes'
import type { AssetTriage } from '../../types/asset.types'

/** Tone and icon of a refusal code: blocked outright, set aside by a person, or held. */
export function triageRefusalLook(code: string | undefined): { tone: Tone; icon: LucideIcon } {
  if (code === 'deny_list' || code === 'invalid_target' || code === 'not_one_target')
    return { tone: 'danger', icon: Ban }
  if (code === 'rejected' || code === 'excluded') return { tone: 'neutral', icon: MinusCircle }
  if (code === 'no_entry') return { tone: 'caution', icon: CircleDashed }
  return { tone: 'caution', icon: Lock }
}

export function ScopeTriageBadge({ triage }: { triage: AssetTriage | undefined }) {
  const { t } = useTranslation()
  if (!triage) return <span className="text-muted-foreground">-</span>
  const discovered = triage.attributionState === 'discovered'
  const scope = triage.scopeStatus
  // "In scope" is said only when the scope engine says an entry covers the
  // asset: scans may also reach an asset no entry covers (the organization's
  // setting for assets outside scope), and that is not coverage.
  if (triage.scanAllowed && scope !== 'not_covered') {
    if (scope === 'in_scope') {
      return (
        <ToneChip
          tone="ok"
          icon={CircleCheck}
          value="in_scope"
          label={t('assets.triage.badge.inScope', 'In scope')}
          title={t(
            'assets.triage.badge.inScopeHint',
            'A scope entry covers it; scans can reach it.'
          )}
        />
      )
    }
    if (scope === 'internal') {
      return (
        <ToneChip
          tone="neutral"
          icon={Network}
          value="internal"
          label={t('assets.triage.badge.internal', 'Internal')}
          title={t(
            'assets.triage.badge.internalHint',
            'A private or internal target. Its scan zone decides which sensor scans it.'
          )}
        />
      )
    }
    // An older answer without the scope status: say only what is known.
    return (
      <ToneChip
        tone="ok"
        icon={CircleCheck}
        value="allowed"
        label={t('assets.triage.badge.scanAllowed', 'Can be scanned')}
        title={t('assets.triage.badge.scanAllowedHint', 'Scans can reach it.')}
      />
    )
  }
  if (triage.scanAllowed) {
    // Not covered, yet scans reach it.
    return (
      <ToneChip
        tone="caution"
        icon={CircleDashed}
        value="not_covered"
        label={t('assets.triage.badge.notInScope', 'Not in scope')}
        title={t(
          'assets.triage.badge.outsideScopeScannedHint',
          'No scope entry covers it. Your setting for assets outside scope still lets scans check it. Add it to scope to scan it as your own, or mark it out of scope.'
        )}
      />
    )
  }
  const code = triage.scanRefusalCode
  const { tone, icon } = triageRefusalLook(code)
  if (code === 'no_entry') {
    return (
      <ToneChip
        tone={tone}
        icon={icon}
        value="no_entry"
        label={t('assets.triage.badge.notInScope', 'Not in scope')}
        title={
          discovered
            ? t(
                'assets.triage.badge.passiveOnlyHint',
                'Discovery found this asset and no scope entry covers it, so it gets passive checks only. Add it to scope to scan it, or mark it out of scope.'
              )
            : scopeRefusalMessage(t, 'no_entry')
        }
      />
    )
  }
  // The guardrail's full name is long; the column shows the short word.
  const label =
    code === 'guardrailed'
      ? t('assets.triage.badge.guardrailed', 'Guardrail hold')
      : scopeRefusalLabel(t, code)
  return (
    <ToneChip
      tone={tone}
      icon={icon}
      value={code}
      label={label}
      title={`${scopeRefusalLabel(t, code)}: ${scopeRefusalMessage(t, code)}`}
    />
  )
}
