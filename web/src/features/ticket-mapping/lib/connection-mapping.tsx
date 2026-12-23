'use client'

import { TriangleAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { useTranslation } from '@/context/i18n-provider'
import type { Integration } from '@/features/integrations/types/integration.types'
import type { MappingProfile } from '../types/ticket-mapping.types'

/** The ticketing part of an integration's config. */
function ticketingConfig(integration: Pick<Integration, 'config'>): Record<string, unknown> {
  const cfg = integration.config as Record<string, unknown> | undefined
  return (cfg?.ticketing as Record<string, unknown> | undefined) ?? {}
}

/** The connection's default project key, or '' when none is chosen. */
export function defaultProjectKey(integration: Pick<Integration, 'config'>): string {
  const key = ticketingConfig(integration).project_key
  return typeof key === 'string' ? key.trim().toUpperCase() : ''
}

/** Project keys tickets of this connection go to: the default project and every routing rule's project. */
export function usedProjectKeys(integration: Pick<Integration, 'config'>): Set<string> {
  const keys = new Set<string>()
  const def = defaultProjectKey(integration)
  if (def) keys.add(def)
  const routing = ticketingConfig(integration).routing
  if (Array.isArray(routing)) {
    for (const rule of routing as { project_key?: unknown }[]) {
      if (typeof rule?.project_key === 'string' && rule.project_key.trim()) {
        keys.add(rule.project_key.trim().toUpperCase())
      }
    }
  }
  return keys
}

/** Where a connection's mappings stand, in one line: none, one in use, or a count. */
export function MappingSummary({ profiles }: { profiles: MappingProfile[] }) {
  const { t } = useTranslation()
  const drifted = profiles.some((p) => p.drifted)
  let text: string
  if (profiles.length === 0) {
    text = t('ticketMapping.connection.none', 'None yet')
  } else if (profiles.length === 1) {
    const p = profiles[0]
    const kind =
      p.object_kind === 'task'
        ? t('ticketMapping.kind.taskShort', 'Tasks')
        : t('ticketMapping.kind.findingShort', 'Findings')
    if (p.published_version === 0) {
      text = t('ticketMapping.connection.oneNotPublished', '{kind}, not published', { kind })
    } else if (p.draft_version > 0) {
      text = t(
        'ticketMapping.connection.oneWithDraft',
        '{kind}, version {v} in use, changes not published',
        { kind, v: p.published_version }
      )
    } else {
      text = t('ticketMapping.connection.one', '{kind}, version {v} in use', {
        kind,
        v: p.published_version,
      })
    }
  } else {
    const open = profiles.filter((p) => p.published_version === 0).length
    text =
      open > 0
        ? t('ticketMapping.connection.manyNotPublished', '{n} mappings, {m} not published', {
            n: profiles.length,
            m: open,
          })
        : t('ticketMapping.connection.many', '{n} mappings', { n: profiles.length })
  }
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span>{text}</span>
      {drifted && (
        <Badge variant="destructive">
          <TriangleAlert className="me-1 h-3 w-3" aria-hidden />
          {t('ticketMapping.list.drifted', 'Jira changed')}
        </Badge>
      )}
    </span>
  )
}
