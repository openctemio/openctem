'use client'

import { ChoiceGroup } from '@/components/ui/choice-group'
import { useTranslation } from '@/context/i18n-provider'

import type { AccessLevel, ConsentAccessLevel, ConsentRequest } from '../api/consent'
import { MCP_FINDINGS_WORK_SCOPE, MCP_WORK_SCOPE, MCP_WRITE_SCOPE } from '../lib/use-mcp-labels'

/** The request with the scopes that the chosen level gives; what the organization refuses stays listed. */
export function requestAtLevel(request: ConsentRequest, level: AccessLevel | ''): ConsentRequest {
  const chosen = request.access_levels?.find((l) => l.level === level)
  if (!chosen) return request
  const refused = request.scopes.filter((s) => !s.granted)
  const given = chosen.scopes.map(
    (scope) =>
      request.scopes.find((s) => s.scope === scope && s.granted) ?? {
        scope,
        title: '',
        write: true,
        granted: true,
        not_allowed: false,
      }
  )
  return { ...request, scopes: [...given, ...refused] }
}

interface AccessChoiceProps {
  levels: ConsentAccessLevel[]
  value: AccessLevel
  onChange: (level: AccessLevel) => void
  verified: boolean
}

/** How much the application may do: all that was asked for first, reading only last. */
export function AccessChoice({ levels, value, onChange, verified }: AccessChoiceProps) {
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
    <div className="space-y-1.5">
      <ChoiceGroup
        label={t('mcp.access.label', 'How much access')}
        value={value}
        options={levels.map((l) => ({ value: l.level, label: label(l) }))}
        onValueChange={onChange}
      />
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
