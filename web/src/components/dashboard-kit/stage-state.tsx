'use client'

/**
 * The state of a CTEM stage as one icon set and words, shared by every view
 * of the stages (the loop widget, the exposure flow). The icon carries the
 * state's colour and shape together (check = on track, triangle = needs
 * attention, cross = off track, minus = not measured); nothing else may
 * recolour it, so a colour never contradicts its icon. "Act here" is marked
 * apart (ActHere), never by filling the state icon.
 */

import { CheckCircle2, CircleMinus, TriangleAlert, XCircle } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { routeGate } from '@/lib/permissions/can-mutate'
import { passesRouteGate } from '@/lib/permissions/route-gate'
import { useAuthStore } from '@/stores/auth-store'
import { cn } from '@/lib/utils'
import type { StageState } from './types'

const ICON: Record<StageState, typeof CheckCircle2> = {
  good: CheckCircle2,
  warn: TriangleAlert,
  crit: XCircle,
  unmeasured: CircleMinus,
}

const TONE: Record<StageState, string> = {
  good: 'text-success',
  warn: 'text-warning',
  crit: 'text-destructive',
  unmeasured: 'text-muted-foreground',
}

/** The state's icon, in its own colour. */
export function StageStateIcon({ state, className }: { state: StageState; className?: string }) {
  const Icon = ICON[state]
  return (
    <Icon
      className={cn('size-3.5 shrink-0', TONE[state], className)}
      aria-hidden
      data-state={state}
    />
  )
}

/** The words of a state ("On track", "Needs attention", ...). */
export function useStageStateText(): (state: StageState) => string {
  const { t } = useTranslation()
  return (state) => {
    switch (state) {
      case 'good':
        return t('dashboardKit.stage.good', 'On track')
      case 'warn':
        return t('dashboardKit.stage.warn', 'Needs attention')
      case 'crit':
        return t('dashboardKit.stage.crit', 'Off track')
      default:
        return t('dashboardKit.stage.unmeasured', 'Not measured')
    }
  }
}

/**
 * "Act here": the stage with the largest gap, a neutral pill with the brand
 * marker dot. `inline` draws it as one text line (dot and words, no pill), for
 * a place where every peer has a plain text line in the same slot: the loop's
 * tiles keep one height and their status chips one baseline.
 */
export function ActHere({
  label,
  className,
  inline = false,
  floating,
}: {
  label?: string
  className?: string
  inline?: boolean
  /**
   * Out of the flow: a one-line pill centred on the top edge of its stage
   * (the value says where it aligns, so it stays inside the card). It adds no
   * height to the row, with or without a label.
   */
  floating?: string
}) {
  const { t } = useTranslation()
  return (
    <span
      className={cn(
        'inline-flex w-fit max-w-full items-center gap-1.5 text-xs font-medium',
        !inline && 'rounded-full bg-muted px-2 py-0.5',
        floating &&
          `absolute top-0 -translate-y-1/2 max-w-none whitespace-nowrap bg-card ${floating}`,
        className
      )}
      data-testid="stage-act-here"
    >
      <span className="size-2 shrink-0 rounded-full bg-signal" aria-hidden />
      {label ?? t('dashboardKit.stage.actHere', 'Act here')}
    </span>
  )
}

/** A stage flag that asks for an action, and the fact shown to someone who cannot take it. */
const DESIGNATE_FLAG = 'dashboards.loop.flag.designate_crown_jewels'
const DESIGNATE_FACT = 'dashboards.loop.flag.no_crown_jewels'

/**
 * The flag a stage shows to this person: an action they cannot take
 * ("Designate crown jewels" for a viewer) becomes the plain fact instead
 * (UX-019: never suggest what the role cannot do). `actionable` says whether
 * the flag is still a call to act.
 */
export function useStageFlag(): (flagKey: string | undefined) => {
  key: string | undefined
  actionable: boolean
} {
  // The route gate read without the tenant context: dashboard cards also
  // render outside it (previews, shared views), where nobody may act.
  const { permissions } = usePermissionsSafe()
  const tenantRole = useAuthStore((st) => st.user?.tenantRole)
  const canDesignate = passesRouteGate(
    routeGate('PATCH /api/v1/assets/{id}/crown-jewel'),
    permissions,
    tenantRole
  )
  return (flagKey) =>
    flagKey === DESIGNATE_FLAG && !canDesignate
      ? { key: DESIGNATE_FACT, actionable: false }
      : { key: flagKey, actionable: true }
}
