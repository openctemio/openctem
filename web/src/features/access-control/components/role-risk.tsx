'use client'

/**
 * What a role can do, in words (api RFC-095 §2.5): a risk tier with the
 * reasons, and the product areas it views or changes. Shown wherever a role
 * is picked or listed, instead of a bare permission count.
 */
import { ShieldAlert, ShieldCheck, ShieldHalf, Shield } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import { SEVERITY_BADGE_SOFT } from '@/lib/severity-colors'
import { cn } from '@/lib/utils'
import { CellNameLine } from '@/features/shared/components/cell-name-line'

import type { RoleRisk, RoleSummary } from '../types/role.types'

const RISK_STYLE: Record<RoleRisk, string> = {
  low: 'border-border text-muted-foreground',
  medium: 'border-primary/30 text-primary',
  high: SEVERITY_BADGE_SOFT.high,
  critical: SEVERITY_BADGE_SOFT.critical,
}

const RISK_ICON: Record<RoleRisk, typeof Shield> = {
  low: ShieldCheck,
  medium: Shield,
  high: ShieldHalf,
  critical: ShieldAlert,
}

/** Areas known to the dictionaries; anything else is shown humanized. */
const KNOWN_AREAS = new Set([
  'ai_access',
  'ai_connections',
  'ai_knowledge',
  'ai_settings',
  'ai_triage',
  'ai_work',
  'assets',
  'attack_surface',
  'audit',
  'automations',
  'compliance',
  'content',
  'ctem',
  'dashboard',
  'dashboards',
  'findings',
  'integrations',
  'pentest',
  'reports',
  'scans',
  'sensors',
  'service_accounts',
  'settings',
  'team',
  'threat_intel',
  'validation',
])

const KNOWN_REASONS = new Set([
  'admin',
  'full_data',
  'manage_people',
  'secrets',
  'api_keys',
  'settings',
  'approve',
  'run_scans',
  'delete',
])

function humanize(id: string): string {
  const s = id.replace(/_/g, ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

export function useRoleWords() {
  const { t } = useTranslation()
  return {
    risk: (r: RoleRisk) => t(`org.roleRisk.${r}`),
    area: (a: string) => (KNOWN_AREAS.has(a) ? t(`org.roleArea.${a}`) : humanize(a)),
    reason: (r: string) => (KNOWN_REASONS.has(r) ? t(`org.roleReason.${r}`) : humanize(r)),
  }
}

export function RoleRiskBadge({ risk, className }: { risk: RoleRisk; className?: string }) {
  const words = useRoleWords()
  const Icon = RISK_ICON[risk]
  return (
    <Badge
      variant="outline"
      className={cn('gap-1 px-1.5 py-0 text-xs font-medium', RISK_STYLE[risk], className)}
      data-testid={`role-risk-${risk}`}
    >
      <Icon className="size-3" aria-hidden="true" />
      {words.risk(risk)}
    </Badge>
  )
}

/**
 * One line under a role's name: why it is risky (when it is) and the areas it
 * changes, then those it only views. `max` caps the areas shown.
 */
/**
 * What a role lets its holders do, as plain sentences ("Passes every
 * permission check. Changes AI triage, Assets and 3 more."): the role list's
 * one-line note and RoleSummaryLine share it. Null when there is nothing to say.
 */
export function useRoleSummaryText(summary: RoleSummary | undefined, max = 4): string | null {
  const { t } = useTranslation()
  const words = useRoleWords()
  if (!summary) return null
  const reasons = summary.reasons.slice(0, 2).map(words.reason)
  const changes = summary.areas.filter((a) => a.level === 'change').map((a) => words.area(a.area))
  const views = summary.areas.filter((a) => a.level === 'view').map((a) => words.area(a.area))
  const parts: string[] = []
  if (reasons.length > 0) parts.push(reasons.join(', '))
  if (changes.length > 0) {
    const shown = changes.slice(0, max)
    const more = changes.length - shown.length
    parts.push(
      t('org.roleSummary.changes', undefined, { areas: shown.join(', ') }) +
        (more > 0 ? ` ${t('org.roleSummary.more', undefined, { count: more })}` : '')
    )
  } else if (views.length > 0) {
    const shown = views.slice(0, max)
    const more = views.length - shown.length
    parts.push(
      t('org.roleSummary.views', undefined, { areas: shown.join(', ') }) +
        (more > 0 ? ` ${t('org.roleSummary.more', undefined, { count: more })}` : '')
    )
  }
  if (parts.length === 0) return null
  // Sentences, not a dotted list: each part starts a new sentence.
  return parts.map((p) => `${p.charAt(0).toUpperCase()}${p.slice(1)}.`).join(' ')
}

export function RoleSummaryLine({
  summary,
  max = 4,
  className,
  id,
  clamp,
}: {
  summary: RoleSummary | undefined
  max?: number
  className?: string
  id?: string
  /** Two lines at most (a table cell): a longer line ends in an ellipsis, its full text the title. */
  clamp?: boolean
}) {
  const line = useRoleSummaryText(summary, max)
  if (!line) return null
  return (
    <p
      id={id}
      title={clamp ? line : undefined}
      data-cut-tooltip={clamp ? '' : undefined}
      className={cn(
        'text-xs text-muted-foreground',
        clamp && 'line-clamp-2 break-words',
        className
      )}
    >
      {line}
    </p>
  )
}

/**
 * A role list's Risk cell on one line: the risk badge, then what the role
 * lets its holders do as a muted note that ends in an ellipsis (its full
 * text in the title).
 */
export function RoleRiskCell({ summary }: { summary: RoleSummary }) {
  const line = useRoleSummaryText(summary, 3)
  return <CellNameLine name={<RoleRiskBadge risk={summary.risk} />} note={line} />
}
