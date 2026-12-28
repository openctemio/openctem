'use client'

import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import type { AssistantStep } from '../types'

type T = ReturnType<typeof useTranslation>['t']

/** What each tool reads, in words (i18n `assistant.tool.<name>`). */
export const TOOL_LABELS: Record<string, string> = {
  search_help: 'Searched the documentation',
  list_findings: 'Read findings',
  get_finding: 'Read a finding',
  finding_stats: 'Counted findings',
  list_active_cves: 'Read vulnerabilities',
  get_vulnerability: 'Read a vulnerability',
  explain_finding_priority: 'Read why it has its priority',
  list_finding_transitions: 'Read the possible status changes',
  get_exposure_chains: 'Read possible attack paths',
  list_remediation_groups: 'Read fixes',
  list_assets: 'Read assets',
  search_assets: 'Searched assets',
  get_asset: 'Read an asset',
  compliance_posture: 'Read compliance results',
  check_scope: 'Checked the scope',
  scope_summary: 'Counted the scope',
  list_campaigns: 'Read campaigns',
  my_work: 'Read your work',
  campaign_report_stats: 'Counted campaign findings',
  get_campaign: 'Read a campaign',
  list_campaign_findings: 'Read campaign findings',
  get_pentest_finding: 'Read a campaign finding',
  list_retests: 'Read retests',
  list_finding_templates: 'Read finding templates',
  list_scans: 'Read scans',
  list_sensors: 'Read sensors',
}

/** Errors of a step that read nothing because it may not, or does not exist. */
const NOT_POSSIBLE = new Set(['unknown_tool', 'permission_denied', 'forbidden', 'ai_act_off'])

/** What a tool lists, for "Looked at 20 of 30 findings". */
const THINGS: Record<string, readonly [key: string, text: string]> = {
  list_findings: ['findings', 'findings'],
  list_campaign_findings: ['findings', 'findings'],
  list_assets: ['assets', 'assets'],
  search_assets: ['assets', 'assets'],
  list_scans: ['scans', 'scans'],
  list_campaigns: ['campaigns', 'campaigns'],
}

/** How much was read, or why an answer is partial. */
export function howMuch(steps: readonly AssistantStep[], part: boolean, t: T): string[] {
  const out = new Set<string>()
  for (const s of steps) {
    const [key, text] = THINGS[s.tool] ?? ['records', 'records']
    const what = { what: t(`assistant.thing.${key}`, text) }
    if (s.cut) out.add(t('assistant.part.cut', 'A result was too long to read whole.'))
    else if (s.total && s.read !== undefined) {
      const n = { read: formatNumber(s.read), total: formatNumber(s.total), ...what }
      out.add(
        s.capped
          ? t('assistant.part.capped', 'Looked at {read} of more than {total} {what}.', n)
          : t('assistant.part.of', 'Looked at {read} of {total} {what}.', n)
      )
    } else if (s.part)
      out.add(t('assistant.part.more', 'Some lists were longer than what was read.'))
  }
  if (part && out.size === 0)
    out.add(t('assistant.part.more', 'Some lists were longer than what was read.'))
  return [...out].slice(0, 2)
}

/** One quiet line per tool the answer read. */
export function Steps({ steps, running = false }: { steps: AssistantStep[]; running?: boolean }) {
  const { t } = useTranslation()
  if (steps.length === 0 && !running) return null
  return (
    <ul className="space-y-0.5 text-xs text-muted-foreground" data-testid="assistant-steps">
      {steps.map((s, i) => {
        const known = TOOL_LABELS[s.tool]
        const label = known
          ? t(`assistant.tool.${s.tool}`, known)
          : s.error && NOT_POSSIBLE.has(s.error)
            ? t('assistant.tool.other', 'Tried something it cannot do')
            : t('assistant.tool.read', 'Read data')
        const refused = s.error === 'permission_denied' || s.error === 'forbidden'
        return (
          <li key={i}>
            {label}
            {refused
              ? `: ${t('assistant.noAccess', 'no access')}`
              : s.error && s.error !== 'unknown_tool'
                ? `: ${t('assistant.notRead', 'could not be read')}`
                : s.total
                  ? `: ${t('assistant.ofTotal', '{read} of {total}', { read: formatNumber(s.read ?? 0), total: formatNumber(s.total) })}`
                  : s.rows
                    ? `: ${formatNumber(s.rows)}`
                    : ''}
          </li>
        )
      })}
      {running && <li className="animate-pulse">{t('assistant.working', 'Working…')}</li>}
    </ul>
  )
}
