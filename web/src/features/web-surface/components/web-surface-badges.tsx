'use client'

import Link from '@/components/link'
import { ShieldOff } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { TonePill, type PillTone } from '@/features/shared'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import type { WebPathCatalogEntry } from '@/lib/api/generated'
import { BreakText } from '@/features/shared/components/break-text'

/** An HTTP method as a fixed-width mono label; write methods stand out. */
export function MethodBadge({ method }: { method?: string }) {
  const m = (method ?? 'ANY').toUpperCase()
  const write = m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE'
  return (
    <span
      className={cn(
        'inline-flex min-w-[3.25rem] justify-center rounded px-1.5 py-0.5 font-mono text-xs font-semibold',
        write ? 'bg-warning/15 text-warning' : 'bg-muted text-muted-foreground'
      )}
    >
      {m}
    </span>
  )
}

/**
 * A path template or an example path: scan output, rendered as text, never as
 * a link that fetches it.
 */
export function PathText({ path, className }: { path?: string; className?: string }) {
  return (
    <span className={cn('font-mono text-sm [overflow-wrap:anywhere]', className)} title={path}>
      <BreakText>{path || '/'}</BreakText>
    </span>
  )
}

const AUTH_TONE: Record<string, PillTone> = {
  none: 'warning',
  required: 'success',
  redirect_login: 'success',
  unknown: 'muted',
}

export function AuthPill({ state }: { state?: string }) {
  const { t } = useTranslation()
  const key = state && state in AUTH_TONE ? state : 'unknown'
  const labels: Record<string, string> = {
    none: t('attackSurface.web.auth.none', 'No auth'),
    required: t('attackSurface.web.auth.required', 'Auth required'),
    redirect_login: t('attackSurface.web.auth.redirect_login', 'Login redirect'),
    unknown: t('attackSurface.web.auth.unknown', 'Unknown'),
  }
  // What each state means, on hover (the label stays the fact).
  const hints: Record<string, string> = {
    none: t('attackSurface.web.auth.noneHint', 'Answered without signing in'),
    required: t('attackSurface.web.auth.requiredHint', 'Asks to sign in'),
    redirect_login: t('attackSurface.web.auth.redirectHint', 'Sends to a sign-in page'),
    unknown: t('attackSurface.web.auth.unknownHint', 'Sign-in not checked yet'),
  }
  return <TonePill tone={AUTH_TONE[key]} label={labels[key]} title={hints[key]} />
}

const SEVERITY_TONE: Record<string, PillTone> = {
  critical: 'destructive',
  high: 'destructive',
  medium: 'warning',
  low: 'info',
  info: 'muted',
}

/**
 * A sensitive-path catalog match: its title, toned by how bad exposure is.
 * `explained` (a detail header, where the chip stands alone) names what the
 * title is: "Sensitive path: Spring Boot actuator index".
 */
export function CatalogBadge({
  entry,
  explained = false,
}: {
  entry?: WebPathCatalogEntry
  explained?: boolean
}) {
  const { t } = useTranslation()
  if (!entry?.key) return null
  const title = entry.title ?? entry.key
  return (
    <TonePill
      tone={SEVERITY_TONE[entry.severity ?? ''] ?? 'muted'}
      label={
        explained
          ? t('attackSurface.web.catalog.chip', 'Sensitive path: {title}', { title })
          : title
      }
      title={
        explained
          ? t('attackSurface.web.catalog.hint', 'Known path that often leaks data')
          : t('attackSurface.web.catalog.title', 'Sensitive path ({category}, {severity})', {
              category: entry.category ?? 'catalog',
              severity: entry.severity ?? 'unknown',
            })
      }
    />
  )
}

/**
 * "Excluded, untested": the endpoint lies under a scope exclusion, so no scan
 * ever sent anything there. It links to the exclusion (where an approver can
 * set its testing mode); absence of findings here is not evidence of safety.
 */
export function ExcludedBadge({ exclusionId }: { exclusionId?: string }) {
  const { t } = useTranslation()
  const label = t('attackSurface.originWeb.metric.untested', 'Excluded, untested')
  const badge = (
    <Badge
      variant="outline"
      className="min-w-0 max-w-full shrink gap-1 border-warning/50 font-normal text-warning"
    >
      <ShieldOff className="h-3 w-3 shrink-0" aria-hidden />
      {/* A narrow cell ends the label in an ellipsis, never cuts it bare. */}
      <span className="min-w-0 truncate" title={label}>
        {label}
      </span>
    </Badge>
  )
  if (!exclusionId) return badge
  return (
    <Link
      href="/scope?tab=exclusions"
      className="inline-flex"
      aria-label={t(
        'attackSurface.web.excludedOpen',
        'Excluded, untested: open the scope exclusions'
      )}
    >
      {badge}
    </Link>
  )
}
