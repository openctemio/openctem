'use client'

/**
 * The open findings of a path (one endpoint's template, or every path under a
 * tree node): severity, title (a link to the finding), the method when the
 * finding is linked to one endpoint, and the path, masked like an example
 * path (no token, digest or opaque id). One list for the endpoint sheet and
 * the Paths tab's node pane. Every value is scan output and renders as text.
 * Checks that found the same thing at the same place are one item, which
 * names the other checks.
 */

import Link from '@/components/link'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import type { WebNodeFinding } from '../api/use-web-paths'
import { MethodBadge, PathText } from './web-surface-badges'

export function PathFindingsList({
  findings,
  total,
  label,
}: {
  findings: WebNodeFinding[]
  total: number
  /** Accessible name of the list. */
  label: string
}) {
  const { t } = useTranslation()
  return (
    <>
      <ul className="divide-y rounded-md border" aria-label={label} data-testid="path-findings">
        {findings.map((f) => (
          <li key={f.id}>
            <Link
              href={`/findings/${encodeURIComponent(f.id)}`}
              className="flex min-h-11 items-center gap-2 px-3 py-2 text-sm hover:bg-muted"
            >
              <SeverityBadge severity={f.severity} />
              <span className="min-w-0 flex-1">
                <span className="line-clamp-2">{f.title}</span>
                <span className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                  {f.method ? <MethodBadge method={f.method} /> : null}
                  <PathText path={f.path} className="min-w-0 truncate" />
                </span>
                {f.also_found_by && f.also_found_by.length > 0 ? (
                  <span className="block text-xs text-muted-foreground" data-testid="also-found-by">
                    {t('attackSurface.web.sheet.alsoFoundBy', 'Also found by: {checks}', {
                      checks: f.also_found_by.join(', '),
                    })}
                  </span>
                ) : null}
              </span>
            </Link>
          </li>
        ))}
      </ul>
      {total > findings.length && (
        <p className="text-xs text-muted-foreground">
          {t(
            'attackSurface.web.sheet.findingsMore',
            'Showing the {shown} most severe of {total}.',
            { shown: findings.length, total }
          )}
        </p>
      )}
    </>
  )
}
