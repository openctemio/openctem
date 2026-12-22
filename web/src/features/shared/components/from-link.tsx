'use client'

import Link from '@/components/link'
import useSWR from 'swr'
import { ArrowLeft } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { useUrlParam } from '@/hooks/use-url-param'
import { get } from '@/lib/api/client'
import { contextEndpoint, contextHref, parseFrom, type ContextRef } from '@/lib/context-link'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

/**
 * "From: <name>": the way back to the object a page was opened from, read
 * from `?from=<kind>:<id>` (lib/context-link.ts). It never changes what the
 * page shows. The name is read through the object's own API (tenant, data
 * scope and permission checked there): another tenant's id, one outside the
 * caller's scope or one they may not read shows only the kind ("From: Asset").
 * A value with an unknown kind or an id that is not a UUID shows nothing and
 * is never sent to the API. The name is untrusted text (an asset name can come
 * from a scanned system): `toDisplayText`, bidi isolation, truncated.
 */

const MAX_NAME_LENGTH = 120

/** The name of an object, read through its API (see FromLink). */
interface Named {
  name?: string
  title?: string
}

export function useContextName(ref: ContextRef | null): { name?: string; loading: boolean } {
  const { currentTenant } = useTenant()
  const key = ref && currentTenant ? contextEndpoint(ref) : null
  const { data, error, isLoading } = useSWR<Named>(key, (url: string) => get<Named>(url), {
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  })
  const raw = error ? undefined : (data?.name ?? data?.title)
  return { name: raw?.trim() ? raw : undefined, loading: !!key && isLoading }
}

export function FromLink({ className }: { className?: string }) {
  const { t } = useTranslation()
  const ref = parseFrom(useUrlParam('from'))
  const { name, loading } = useContextName(ref)
  if (!ref) return null
  const kind = t(`common.from.kind.${ref.kind}`)
  const shown = name ? toDisplayText(name, MAX_NAME_LENGTH) : kind
  return (
    <Link
      href={contextHref(ref)}
      data-testid="from-link"
      aria-busy={loading || undefined}
      title={name ? `${kind}: ${shown}` : undefined}
      className={cn(
        'inline-flex h-7 min-w-0 max-w-full items-center gap-1.5 self-start rounded-md border bg-secondary px-2 text-xs text-secondary-foreground hover:bg-secondary/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
        className
      )}
    >
      <ArrowLeft className="h-3.5 w-3.5 shrink-0 text-muted-foreground" aria-hidden />
      <span className="shrink-0 text-muted-foreground">{t('common.from.label')}</span>
      {loading ? (
        <span
          className="block h-3 w-32 animate-pulse rounded-sm bg-muted-foreground/20 motion-reduce:animate-none"
          aria-label={t('common.loading', 'Loading')}
        />
      ) : (
        <span dir="auto" className="min-w-0 max-w-60 truncate font-medium [unicode-bidi:isolate]">
          {shown}
        </span>
      )}
    </Link>
  )
}
