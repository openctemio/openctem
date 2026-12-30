'use client'

import { Check, X } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import { Checkbox } from '@/components/ui/checkbox'
import { useTranslation } from '@/context/i18n-provider'
import { useFormatList } from '@/lib/format-list'
import { cn } from '@/lib/utils'

import type { ConsentRequest } from '../api/consent'
import { MCP_READ_SCOPE, useMcpLabels } from '../lib/use-mcp-labels'

interface ConsentScopesProps {
  request: ConsentRequest
  /** The answer to "Read for you", when it is a choice. */
  wideRead: boolean
  onWideRead: (on: boolean) => void
  disabled?: boolean
}

/**
 * What the application will be able to do, one line each. "Read for you"
 * comes first, and is a choice when narrower reading is asked for too: its
 * text then names that reading, which gets no lines of its own.
 */
export function ConsentScopes({ request, wideRead, onWideRead, disabled }: ConsentScopesProps) {
  const { t } = useTranslation()
  const formatList = useFormatList()
  const { scopeTitle, scopeTitleAmong, scopePart, scopeLimits } = useMcpLabels()
  const allowed = request.scopes.filter((s) => s.granted).map((s) => s.scope)
  const asks = request.wide_read_available === true
  const wide = request.scopes.filter((s) => s.scope === MCP_READ_SCOPE)
  const others = request.scopes.filter((s) => s.scope !== MCP_READ_SCOPE)
  const covered = asks ? others.filter((s) => s.granted && !s.write) : []
  const rest = others.filter((s) => !covered.includes(s))
  return (
    <ul className="space-y-1.5">
      {[...wide, ...rest].map((s) =>
        asks && s.granted && s.scope === MCP_READ_SCOPE ? (
          <li key={s.scope} className="flex items-start gap-2 text-sm">
            <Checkbox
              id="consent-wide-read"
              checked={wideRead}
              onCheckedChange={(v) => onWideRead(v === true)}
              disabled={disabled}
              className="mt-0.5"
              aria-describedby="consent-wide-read-desc"
            />
            <div className="space-y-0.5">
              <label htmlFor="consent-wide-read">{scopeTitle(s.scope, s.title)}</label>
              <div id="consent-wide-read-desc" className="text-muted-foreground text-xs">
                {scopeLimits(s.scope).map((line) => (
                  <p key={line}>{line}</p>
                ))}
                <p>
                  {t(
                    'mcp.consent.wideReadDesc',
                    'Without it, the application reads only: {parts}.',
                    { parts: formatList(covered.map((c) => scopePart(c.scope))) }
                  )}
                </p>
              </div>
            </div>
          </li>
        ) : (
          <li key={s.scope} className="flex items-start gap-2 text-sm">
            {s.granted ? (
              <Check className="mt-0.5 h-4 w-4 shrink-0 text-success" aria-hidden />
            ) : (
              <X className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
            )}
            <span className={s.granted ? undefined : 'text-muted-foreground'}>
              {/* The space is on the title: a tag on its own line starts at the edge. */}
              <span className={cn('mr-2', !s.granted && 'line-through')}>
                {scopeTitleAmong(s.scope, allowed, s.title)}
              </span>
              {s.not_allowed && (
                <span className="text-xs">
                  {t('mcp.consent.notAllowed', '(not allowed by your organization)')}
                </span>
              )}
              {s.write && s.granted && (
                <Badge variant="destructive">{t('mcp.consent.changesData', 'Changes data')}</Badge>
              )}
              {!s.granted && (
                <span className="sr-only">
                  {' '}
                  {t('mcp.consent.notGranted', '(not granted: you do not have this access here)')}
                </span>
              )}
              {s.granted &&
                scopeLimits(s.scope).map((line) => (
                  <span key={line} className="text-muted-foreground block text-xs">
                    {line}
                  </span>
                ))}
            </span>
          </li>
        )
      )}
    </ul>
  )
}
