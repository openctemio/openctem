'use client'

import { useMemo, useState } from 'react'
import { Check, ChevronRight, Minus } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { cn } from '@/lib/utils'
import { BreakText } from '@/features/shared/components/break-text'
import { useTranslation } from '@/context/i18n-provider'
import { featureCapabilities, useAuthzReference } from '../lib/authz-reference'

interface RoleCapabilitiesProps {
  /** The role's permissions. */
  permissions: readonly string[]
  /** Owner and admin pass every permission check. */
  adminBypass: boolean
}

/**
 * What a role can do in each feature, from the generated authorization
 * reference: how many of the feature's gated actions its permissions pass, and
 * which of the feature's permissions it holds. The same data as the
 * documentation's per-feature pages.
 */
export function RoleCapabilities({ permissions, adminBypass }: RoleCapabilitiesProps) {
  const { t } = useTranslation()
  const { reference, unavailable } = useAuthzReference()
  const [open, setOpen] = useState<Set<string>>(new Set())

  const rows = useMemo(
    () => (reference ? featureCapabilities(reference, permissions, adminBypass) : []),
    [reference, permissions, adminBypass]
  )
  const names = useMemo(() => {
    const m = new Map<string, string>()
    for (const p of reference?.permissions ?? []) m.set(p.id, p.name)
    return m
  }, [reference])

  if (unavailable) {
    return (
      <p className="text-sm text-muted-foreground">
        {t(
          'org.roleCaps.unavailable',
          'The authorization reference is not available in this build.'
        )}
      </p>
    )
  }
  if (!reference) {
    return (
      <div className="space-y-2" aria-busy="true">
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    )
  }

  const toggle = (id: string) =>
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        {adminBypass
          ? t('org.roleCaps.adminBypass', 'Owners and administrators pass every permission check.')
          : t(
              'org.roleCaps.intro',
              'Actions this role’s permissions allow, by feature. Teams still decide which assets it sees, and a disabled module hides the feature.'
            )}
      </p>
      <ul className="divide-y rounded-md border">
        {rows.map(({ feature, held, allowedRoutes, gatedRoutes }) => {
          const none = allowedRoutes === 0
          const all = gatedRoutes > 0 && allowedRoutes === gatedRoutes
          return (
            <li key={feature.id}>
              <Collapsible open={open.has(feature.id)} onOpenChange={() => toggle(feature.id)}>
                <CollapsibleTrigger className="flex w-full items-center gap-3 px-3 py-2 text-start hover:bg-muted/50">
                  <ChevronRight
                    className={cn(
                      'h-4 w-4 shrink-0 text-muted-foreground transition-transform',
                      open.has(feature.id) && 'rotate-90'
                    )}
                  />
                  <span
                    className={cn(
                      'min-w-0 flex-1 break-words text-sm',
                      none && 'text-muted-foreground'
                    )}
                  >
                    {feature.title}
                  </span>
                  <Badge
                    variant={all ? 'default' : none ? 'outline' : 'secondary'}
                    className="shrink-0 font-normal tabular-nums"
                  >
                    {t('org.roleCaps.actionsOf', '{allowed} of {total} actions', {
                      allowed: allowedRoutes,
                      total: gatedRoutes,
                    })}
                  </Badge>
                </CollapsibleTrigger>
                <CollapsibleContent>
                  <div className="min-w-0 space-y-1 pb-3 ps-9 pe-3">
                    <p className="break-words text-xs text-muted-foreground">
                      {feature.description}
                    </p>
                    <ul className="space-y-1 pt-1">
                      {feature.permissions.map((p) => {
                        const has = held.includes(p)
                        return (
                          <li
                            key={p}
                            data-testid="role-capability-permission"
                            className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-sm"
                          >
                            {has ? (
                              <Check
                                className="h-3.5 w-3.5 shrink-0 text-success"
                                aria-label={t('org.roleCaps.held', 'Held')}
                              />
                            ) : (
                              <Minus
                                className="h-3.5 w-3.5 shrink-0 text-muted-foreground"
                                aria-label={t('org.roleCaps.notHeld', 'Not held')}
                              />
                            )}
                            <span
                              className={cn('min-w-0 break-words', !has && 'text-muted-foreground')}
                            >
                              {names.get(p) ?? p}
                            </span>
                            <code className="min-w-0 text-xs text-muted-foreground [overflow-wrap:anywhere]">
                              <BreakText>{p}</BreakText>
                            </code>
                          </li>
                        )
                      })}
                    </ul>
                  </div>
                </CollapsibleContent>
              </Collapsible>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
