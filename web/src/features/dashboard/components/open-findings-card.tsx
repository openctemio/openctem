'use client'

/**
 * The open findings figure, the same on every page that says it (server
 * docs/specs/figures-agree.md): the work, the informational findings beside
 * it, and what is not seen lately or held. Each number links to the list that
 * holds exactly those findings, whatever the viewer's list preference is.
 */

import { useState } from 'react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { formatCount } from '../lib/format'
import type { OpenFigures } from '../hooks/use-ctem-dashboard'

const NOT_HELD = 'state=open&informational=false&verification_state_not=held'

export const OPEN_FIGURE_LINKS = {
  work: `/findings?${NOT_HELD}`,
  informational: '/findings?state=open&informational=only&verification_state_not=held',
  notSeenLately: `/findings?${NOT_HELD}&observation=stale`,
  held: '/findings?state=open&informational=true&verification_state=held',
}

/** How long the change in counting is told. */
const NOTICE_MS = 30 * 86_400_000

const noticeKey = (tenantId: string, since: string) =>
  `openctem.openCountNotice.${tenantId}.${since}`

// A browser that refuses storage shows the notice again: never an error.
function wasDismissed(key: string): boolean {
  try {
    return window.localStorage.getItem(key) === '1'
  } catch {
    return false
  }
}

function CountingNotice({ tenantId, open }: { tenantId: string; open: OpenFigures }) {
  const { t, locale } = useTranslation()
  const [dismissed, setDismissed] = useState('')
  const since = open.counted_this_way_since
  // The age is read once: a render must not depend on the clock.
  const [now] = useState(() => Date.now())
  if (!open.before || !since || now - new Date(since).getTime() > NOTICE_MS) return null
  const key = noticeKey(tenantId, since)
  if (dismissed === key || wasDismissed(key)) return null
  const dismiss = () => {
    try {
      window.localStorage.setItem(key, '1')
    } catch {
      // Dismissed for this visit only.
    }
    setDismissed(key)
  }
  return (
    <div
      role="status"
      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/40 p-3 text-sm"
    >
      <p className="min-w-0 flex-1 basis-60">
        {t(
          'insights.openFindings.notice',
          'Informational findings are now counted apart. Before: {before}. Now: {work}, plus {informational} informational. No finding was closed or deleted.',
          {
            before: formatCount(open.before.total, locale),
            work: formatCount(open.work, locale),
            informational: formatCount(open.informational, locale),
          }
        )}
      </p>
      <Button variant="ghost" size="sm" onClick={dismiss}>
        {t('insights.openFindings.dismiss', 'Dismiss')}
      </Button>
    </div>
  )
}

export function OpenFindingsCard({
  tenantId,
  open,
  neverFound = false,
}: {
  tenantId: string
  /** Absent while loading and with an API that does not send the block. */
  open?: OpenFigures
  /** No finding was ever recorded: the figure is not measured, not 0. */
  neverFound?: boolean
}) {
  const { t, locale } = useTranslation()
  if (!open) return null
  const title = t('insights.openFindings.title', 'Open findings')
  const n = (value: number) => formatCount(value, locale)
  const notMeasured = neverFound && open.work + open.informational + open.held === 0

  const lines = [
    open.informational > 0 && {
      href: OPEN_FIGURE_LINKS.informational,
      text:
        t('insights.openFindings.informational', 'Plus {count} informational', {
          count: n(open.informational),
        }) +
        (open.informational_overdue > 0
          ? t('insights.openFindings.overdue', ', {count} overdue', {
              count: n(open.informational_overdue),
            })
          : ''),
    },
    open.not_seen_lately > 0 && {
      href: OPEN_FIGURE_LINKS.notSeenLately,
      text: t('insights.openFindings.notSeenLately', '{count} not seen lately', {
        count: n(open.not_seen_lately),
      }),
    },
    open.held > 0 && {
      href: OPEN_FIGURE_LINKS.held,
      text: t('insights.openFindings.held', '{count} held for a check', { count: n(open.held) }),
    },
  ].filter((l): l is { href: string; text: string } => !!l)

  return (
    <div className="space-y-3">
      <CountingNotice tenantId={tenantId} open={open} />
      <Card>
        <CardHeader>
          <CardTitle className="text-sm font-medium">{title}</CardTitle>
        </CardHeader>
        <CardContent>
          {notMeasured ? (
            <p className="text-muted-foreground">
              {t('insights.openFindings.notMeasured', 'Not measured')}
            </p>
          ) : (
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <Link
                href={OPEN_FIGURE_LINKS.work}
                aria-label={t(
                  'insights.openFindings.workLabel',
                  '{count, plural, one {# open finding} other {# open findings}}',
                  { count: n(open.work) }
                )}
                className="inline-flex min-h-11 min-w-11 items-center text-3xl font-semibold tabular-nums hover:underline focus-visible:underline"
              >
                {n(open.work)}
              </Link>
              <ul className="flex min-w-0 flex-col text-sm">
                {lines.map((line) => (
                  <li key={line.href}>
                    <Link
                      href={line.href}
                      className="inline-flex min-h-9 items-center text-muted-foreground hover:text-foreground hover:underline focus-visible:underline"
                    >
                      {line.text}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
