'use client'

import { OptionCards } from '@/components/ui/option-cards'
import { useTranslation } from '@/context/i18n-provider'

import type { AccessLevel, ConsentAccessLevel, ConsentRequest, ConsentScope } from '../api/consent'
import {
  MCP_FINDINGS_WORK_SCOPE,
  MCP_WORK_SCOPE,
  MCP_WORK_TAKE_SCOPE,
  MCP_WRITE_SCOPE,
} from '../lib/use-mcp-labels'

const given = (scope: string): ConsentScope => ({
  scope,
  title: '',
  write: true,
  granted: true,
  not_allowed: false,
})

/**
 * The request with what the chosen level gives. What the organization refuses
 * stays listed, and so does work the person gave the application before, which
 * goes on at every level but reading.
 */
export function requestAtLevel(request: ConsentRequest, level: AccessLevel | ''): ConsentRequest {
  const chosen = request.access_levels?.find((l) => l.level === level)
  const scopes = chosen
    ? [
        ...chosen.scopes.map(
          (scope) => request.scopes.find((s) => s.scope === scope && s.granted) ?? given(scope)
        ),
        ...request.scopes.filter((s) => !s.granted),
      ]
    : request.scopes
  if (request.work?.agreed !== true || level === 'read') return { ...request, scopes }
  const others = scopes.filter((s) => s.scope !== MCP_WORK_TAKE_SCOPE)
  return { ...request, scopes: [...others, given(MCP_WORK_TAKE_SCOPE)] }
}

interface AccessChoiceProps {
  levels: ConsentAccessLevel[]
  value: AccessLevel
  onChange: (level: AccessLevel) => void
  verified: boolean
  /** The person gave this application work before. */
  hasWork: boolean
  labelledBy: string
}

/** How much the application may do: all that was asked for first, reading only last. */
export function AccessChoice({
  levels,
  value,
  onChange,
  verified,
  hasWork,
  labelledBy,
}: AccessChoiceProps) {
  const { t } = useTranslation()
  const label = ({ level, scopes }: ConsentAccessLevel): string => {
    if (level === 'read') return t('mcp.access.read', 'Read only')
    if (scopes.includes(MCP_WRITE_SCOPE)) return t('mcp.access.all', 'Do whatever you may do')
    if (scopes.includes(MCP_FINDINGS_WORK_SCOPE))
      return t('mcp.access.findings', 'Work on findings for you')
    if (scopes.includes(MCP_WORK_SCOPE)) return t('mcp.access.propose', 'Read, comment and propose')
    return t('mcp.access.asked', 'All it asks for')
  }
  return (
    <div className="space-y-1.5 pb-1.5">
      <OptionCards
        labelledBy={labelledBy}
        value={value}
        options={levels.map((l) => ({ key: l.level, label: label(l) }))}
        onChange={onChange}
      />
      {hasWork && value === 'read' && (
        // empty-state-ok: what the choice above does
        <p className="text-cap text-muted-foreground">
          {t(
            'mcp.access.noWork',
            'This connection takes no work, including work you gave this application before.'
          )}
        </p>
      )}
      {!verified && (
        <p className="text-cap text-muted-foreground">
          {t(
            'mcp.access.unverified',
            'Nobody vouches for this application, so it starts at Read only.'
          )}
        </p>
      )}
    </div>
  )
}
