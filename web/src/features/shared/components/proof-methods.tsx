'use client'

/**
 * The ways something can be proven (a fix, a closure): one row per method,
 * each with its state and its own actions. One component for every page that
 * lists ways to verify, so the words, the states and the action places stay
 * the same everywhere.
 *
 *   Retest  Recommended      ◌ Available     [Retest now] [Add check] [...]
 *   Re-runs the check that found it against its target.
 *   Evidence review          ◐ In progress: 2 of 3            [Open checklist]
 *   The verification checklist, signed off as the risk tier requires.
 *   Reachability check       ○ Not available
 *   The asset has no network address.
 *
 * - The state is one of five, in words with an icon (never colour alone):
 *   Available, Not available (the reason is the row's text), In progress,
 *   Passed, Failed. A caller may name it more precisely ("In progress: 2 of 3").
 * - The recommended method comes first and says so. Unavailable methods go
 *   last, with their reason in place of the description.
 * - One primary button for the whole list: the first main action of the
 *   first method that can still move the proof forward. Every other action is
 *   secondary. From 768 px up the first three actions of a row sit at its
 *   end and the rest go to a "..." menu; on a phone the row stacks and its
 *   actions are the shared ActionMenu (a bottom sheet when it does not fit),
 *   with the primary as its own button.
 * - Permission gating stays with the caller: pass only the actions the
 *   viewer may use. The server stays the authority on every action.
 */

import * as React from 'react'
import { MoreHorizontal, Star, type LucideIcon } from 'lucide-react'

import { ActionMenu, type ActionMenuAction } from '@/components/ui/action-menu'
import { Button } from '@/components/ui/button'
import { DisabledReason } from '@/components/ui/disabled-reason'
import { HealthStatus } from '@/components/ui/health-status'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import type { HealthState } from '@/lib/health-colors'
import { cn } from '@/lib/utils'

export type ProofMethodState = 'available' | 'unavailable' | 'running' | 'passed' | 'failed'

export interface ProofMethodAction {
  id: string
  label: string
  icon: LucideIcon
  onSelect: () => void
  /** The action moves the proof forward (Retest now, Open checklist): it may be the primary. */
  main?: boolean
  /** Shown but off, with this reason (a retest already running). */
  disabledReason?: string
  /** Tooltip: what the action does. */
  title?: string
  busy?: boolean
}

export interface ProofMethod {
  key: string
  name: string
  state: ProofMethodState
  /** A more precise state ("In progress: 2 of 3"); defaults to the state's word. */
  stateLabel?: string
  /** What the method does, or, when not available, why not. */
  why?: React.ReactNode
  /** Further lines: the last result, a warning. */
  detail?: React.ReactNode
  recommended?: boolean
  actions?: ProofMethodAction[]
  /** A control that brings its own dialog (a connector scan): shown after the actions. */
  extra?: React.ReactNode
}

const STATE_HEALTH: Record<ProofMethodState, HealthState> = {
  available: 'queued',
  unavailable: 'off',
  running: 'run',
  passed: 'ok',
  failed: 'down',
}

const STATE_LABEL: Record<ProofMethodState, string> = {
  available: 'Available',
  unavailable: 'Not available',
  running: 'In progress',
  passed: 'Passed',
  failed: 'Failed',
}

/**
 * Recommended first, then the methods that can be used or made usable (an
 * unavailable retest that "Import newer results" or "Add check" re-enables),
 * the ones with nothing to do last; otherwise the given order.
 */
export function orderProofMethods<
  T extends Pick<ProofMethod, 'recommended' | 'state'> & { actions?: unknown[] },
>(methods: T[]): T[] {
  const rank = (m: T) =>
    m.recommended ? 0 : m.state === 'unavailable' && !m.actions?.length ? 2 : 1
  return methods
    .map((m, i) => ({ m, i }))
    .sort((a, b) => rank(a.m) - rank(b.m) || a.i - b.i)
    .map(({ m }) => m)
}

/**
 * The one primary action of a list (already ordered): the first enabled main
 * action of a method that is not passed or running.
 */
export function primaryProofAction(
  methods: ProofMethod[]
): { method: string; action: string } | null {
  for (const m of methods) {
    if (m.state === 'passed' || m.state === 'running') continue
    const a = m.actions?.find((x) => x.main && !x.disabledReason && !x.busy)
    if (a) return { method: m.key, action: a.id }
  }
  return null
}

export interface ProofMethodListProps {
  methods: ProofMethod[]
  /** Accessible name of the list ("Ways to prove the fix"). */
  label: string
  /** No primary button (the proof is already complete). */
  noPrimary?: boolean
  className?: string
}

export function ProofMethodList({ methods, label, noPrimary, className }: ProofMethodListProps) {
  const ordered = orderProofMethods(methods)
  const primary = noPrimary ? null : primaryProofAction(ordered)
  return (
    <ul
      data-slot="proof-methods"
      aria-label={label}
      className={cn('max-w-3xl min-w-0 divide-y divide-border-subtle', className)}
    >
      {ordered.map((m) => (
        <ProofMethodRow
          key={m.key}
          method={m}
          primaryAction={primary?.method === m.key ? primary.action : undefined}
        />
      ))}
    </ul>
  )
}

function ProofMethodRow({
  method,
  primaryAction,
}: {
  method: ProofMethod
  primaryAction?: string
}) {
  const { t } = useTranslation()
  const isPhone = useIsMobile()
  const stateLabel =
    method.stateLabel ?? t(`common.proofMethods.state.${method.state}`, STATE_LABEL[method.state])
  return (
    <li
      data-slot="proof-method"
      data-method={method.key}
      data-state={method.state}
      className="flex min-w-0 flex-col gap-2 py-3 first:pt-0 last:pb-0 md:flex-row md:items-start md:gap-4"
    >
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <span
            className={cn(
              'text-body font-medium',
              method.state === 'unavailable' && 'text-muted-foreground'
            )}
          >
            {method.name}
          </span>
          {method.recommended && (
            <span
              data-slot="proof-method-recommended"
              className="inline-flex items-center gap-1 text-cap text-muted-foreground"
            >
              <Star className="size-3" aria-hidden />
              {t('common.proofMethods.recommended', 'Recommended')}
            </span>
          )}
          <HealthStatus
            state={STATE_HEALTH[method.state]}
            label={stateLabel}
            value={method.state}
            className="max-w-full"
          />
        </div>
        {method.why && <p className="text-body text-muted-foreground">{method.why}</p>}
        {method.detail && (
          <div className="space-y-1 text-cap text-muted-foreground">{method.detail}</div>
        )}
      </div>
      <RowActions method={method} primaryAction={primaryAction} isPhone={isPhone} />
    </li>
  )
}

function RowActions({
  method,
  primaryAction,
  isPhone,
}: {
  method: ProofMethod
  primaryAction?: string
  isPhone: boolean
}) {
  const { t } = useTranslation()
  const actions = method.actions ?? []
  if (actions.length === 0 && !method.extra) return null

  const primary = actions.find((a) => a.id === primaryAction)
  const rest = actions.filter((a) => a !== primary)
  // A phone keeps the primary as a button and puts the rest in the shared
  // menu; a wider screen shows the first three and folds the others.
  // A single action is never folded: the menu would draw it as an icon-only
  // button, and a labelled button says what it does.
  const keep = isPhone ? 0 : primary ? 2 : 3
  const inline = rest.length - keep === 1 ? rest : rest.slice(0, keep)
  const folded = rest.slice(inline.length)
  const menuLabel = t('common.proofMethods.actionsFor', 'Actions for {name}', {
    name: method.name,
  })
  const items: ActionMenuAction[] = folded.map((a) => ({
    id: a.id,
    label: a.label,
    icon: a.icon,
    onSelect: a.onSelect,
    disabledReason: a.disabledReason,
  }))

  return (
    <div
      data-slot="proof-method-actions"
      className="flex shrink-0 flex-wrap items-center gap-2 md:justify-end"
    >
      {primary && <ActionButton action={primary} primary />}
      {inline.map((a) => (
        <ActionButton key={a.id} action={a} />
      ))}
      {method.extra}
      {items.length > 0 && (
        <ActionMenu
          items={items}
          title={method.name}
          label={menuLabel}
          trigger={
            isPhone ? (
              <Button variant="outline" size="sm" aria-label={menuLabel}>
                <MoreHorizontal className="size-4" aria-hidden />
                {t('common.proofMethods.more', 'More')}
              </Button>
            ) : (
              <Button variant="ghost" size="icon-sm" aria-label={menuLabel}>
                <MoreHorizontal className="size-4" aria-hidden />
              </Button>
            )
          }
        />
      )}
    </div>
  )
}

function ActionButton({ action, primary }: { action: ProofMethodAction; primary?: boolean }) {
  const Icon = action.icon
  const disabled = !!action.disabledReason || !!action.busy
  return (
    <DisabledReason reason={action.disabledReason}>
      <Button
        variant={primary ? 'default' : 'outline'}
        size="sm"
        onClick={action.onSelect}
        disabled={disabled}
        title={action.disabledReason ? undefined : action.title}
        data-slot="proof-method-action"
        data-action={action.id}
        data-primary={primary ? 'true' : undefined}
      >
        <Icon className={cn('size-3.5', action.busy && 'animate-spin')} aria-hidden />
        {action.label}
      </Button>
    </DisabledReason>
  )
}
