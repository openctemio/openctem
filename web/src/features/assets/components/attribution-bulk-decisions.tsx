'use client'

/**
 * The ownership decisions on many assets at once (Ours, Watch only, Not ours,
 * Ours on third-party infrastructure): one action set for every list that
 * decides ownership (Assets › Needs attention, Attack surface › Review).
 *
 * Every decision goes through POST /api/v1/easm/candidates/decisions
 * (assets:write, audited per asset; the server answers `not_found` for an
 * asset outside the caller's data scope). Nothing is lost: Ours adds exact
 * scope entries that the toast's Undo removes again, Watch only is changed
 * back from the same menu, and Not ours (the asset leaves the inventory) is
 * confirmed with its count first and stays listed under Attack surface ›
 * Review, Not ours, where it can be decided again.
 */

import { useState, type ReactNode } from 'react'
import { Ban, Check, Eye, Network, type LucideIcon } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { del } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import type { EASMConfirmScopeResult, EASMDecisionResult } from '@/lib/api/generated'
import { Permission, usePermissions } from '@/lib/permissions'
import { UNDO_TOAST_MS } from '@/lib/undo-toast'
import { invalidateScopeCache } from '@/features/scope/api/use-scope-api'
import {
  MAX_DECISION_BATCH,
  useDecideReviewBatch,
} from '@/features/attack-surface/hooks/use-easm-review'
import { attributionStateLabel, type AttributionDecision } from '../lib/attribution'
import { decisionLabel } from './asset-attribution-section'

type TFn = ReturnType<typeof useTranslation>['t']

/**
 * What a confirmation did to scope, as one toast; the entries it added can be
 * removed again from the toast (Undo deletes exactly those entries).
 */
export function reportConfirmScope(
  t: TFn,
  scope: EASMConfirmScopeResult | undefined,
  onUndone?: () => void,
  /** The caller may delete scope entries (the Undo calls DELETE /scope/targets). */
  canUndo = true
) {
  if (!scope) return
  if (scope.skipped === 'needs_scope_write') {
    toast.info(
      t(
        'attackSurface.queue.scopeSkipped.needs_scope_write',
        'Recorded as yours. Adding them to scope needs permission to edit scope.'
      )
    )
    return
  }
  const added = (scope.entries ?? []).filter((e) => e.outcome === 'added' && e.target_id)
  const refused = (scope.entries ?? []).filter((e) => e.outcome === 'refused')
  if (refused.length > 0) {
    toast.warning(
      t(
        'attackSurface.queue.scopeRefused',
        '{count} could not be added to scope ({first}: {code})',
        {
          count: refused.length,
          first: refused[0].pattern ?? refused[0].name ?? '',
          code: refused[0].code ?? '',
        }
      )
    )
  }
  if (added.length === 0) return
  const ids = added.map((e) => e.target_id as string)
  toast.success(
    added.length === 1
      ? t('attackSurface.queue.scopeAdded.one', 'Added {pattern} to scope', {
          pattern: added[0].pattern ?? '',
        })
      : t('attackSurface.queue.scopeAdded.other', 'Added {count} entries to scope', {
          count: added.length,
        }),
    {
      duration: UNDO_TOAST_MS,
      action: !canUndo
        ? undefined
        : {
            label: t('attackSurface.queue.undo', 'Undo'),
            onClick: () => {
              void (async () => {
                try {
                  await Promise.all(
                    ids.map((id) => del<void>(`/api/v1/scope/targets/${encodeURIComponent(id)}`))
                  )
                  await invalidateScopeCache()
                  toast.success(t('attackSurface.queue.undone', 'Removed the scope entries again'))
                  onUndone?.()
                } catch (e) {
                  toast.error(
                    getErrorMessage(
                      e,
                      t('attackSurface.queue.undoFailed', 'Could not remove the entries')
                    )
                  )
                }
              })()
            },
          },
    }
  )
}

/** The decisions, in menu order (Not ours last, set apart). */
const DECISIONS: { state: AttributionDecision; icon: LucideIcon }[] = [
  { state: 'confirmed', icon: Check },
  { state: 'monitor_only', icon: Eye },
  { state: 'dependency', icon: Network },
  { state: 'rejected', icon: Ban },
]

function merge(a: EASMDecisionResult, b: EASMDecisionResult): EASMDecisionResult {
  return {
    ...a,
    decided: [...(a.decided ?? []), ...(b.decided ?? [])],
    not_found: [...(a.not_found ?? []), ...(b.not_found ?? [])],
    scope:
      a.scope || b.scope
        ? {
            ...(a.scope ?? b.scope),
            entries: [...(a.scope?.entries ?? []), ...(b.scope?.entries ?? [])],
          }
        : undefined,
  }
}

export interface AttributionBulkDecisions {
  /** The viewer holds assets:write (else nothing is drawn). */
  available: boolean
  /** The decisions for these assets, as menu items (a row's menu, a bar's menu). */
  items: (ids: string[]) => ActionMenuEntry[]
  /** The bulk bar's one direct action: "Decide" with every decision, for the selection. */
  actions: ReactNode
  /** The Not ours confirmation: render once on the page. */
  dialogs: ReactNode
  /** Records one decision for the given assets (toasts included). */
  apply: (ids: string[], state: AttributionDecision) => Promise<void>
  saving: boolean
}

/**
 * The ownership decisions for a selection (`ids`) or a row (`items([id])`).
 * `exclude` leaves out the decision the rows already carry (the Not ours list
 * offers no Not ours).
 */
export function useAttributionBulkDecisions({
  ids,
  exclude = [],
  onDone,
}: {
  ids: string[]
  exclude?: AttributionDecision[]
  /** After a decision was recorded (refetch, clear the selection). */
  onDone: () => void
}): AttributionBulkDecisions {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const available = can(Permission.AssetsWrite)
  const { decide, saving } = useDecideReviewBatch()
  const [rejecting, setRejecting] = useState<string[] | null>(null)

  const apply = async (assetIds: string[], state: AttributionDecision) => {
    if (assetIds.length === 0) return
    try {
      // The endpoint takes MAX_DECISION_BATCH at a time: every asset is sent.
      let res: EASMDecisionResult = {}
      for (let i = 0; i < assetIds.length; i += MAX_DECISION_BATCH) {
        res = merge(res, await decide(assetIds.slice(i, i + MAX_DECISION_BATCH), state))
      }
      const done = res.decided?.length ?? 0
      const missed = res.not_found?.length ?? 0
      const label = attributionStateLabel(t, state)
      if (done > 0)
        toast.success(
          done === 1
            ? t('attackSurface.queue.decided.one', '1 asset set to {state}', { state: label })
            : t('attackSurface.queue.decided.other', '{count} assets set to {state}', {
                count: done,
                state: label,
              })
        )
      if (missed > 0)
        toast.warning(
          t('attackSurface.queue.notFound', '{count} not changed: no longer available to you', {
            count: missed,
          })
        )
      reportConfirmScope(t, res.scope, onDone, can(Permission.ScopeDelete))
      onDone()
    } catch (e) {
      toast.error(
        getErrorMessage(e, t('attackSurface.queue.decideFailed', 'Could not save the decision'))
      )
    }
  }

  const items = (target: string[]): ActionMenuEntry[] =>
    available
      ? DECISIONS.filter((d) => !exclude.includes(d.state)).map((d) => ({
          id: `decision-${d.state}`,
          label: decisionLabel(t, d.state),
          icon: d.icon,
          // Not ours takes the asset out of the inventory: set apart, confirmed.
          section: d.state === 'rejected' ? 'reject' : 'decide',
          disabledReason: saving ? t('assets.bulk.busy', 'Another change is running') : undefined,
          onSelect: () =>
            d.state === 'rejected' ? setRejecting(target) : void apply(target, d.state),
        }))
      : []

  const decideLabel = t('assets.bulkDecision.decide', 'Decide')
  const actions = available ? (
    <ActionMenu
      title={decideLabel}
      label={decideLabel}
      items={items(ids)}
      trigger={
        <Button
          iconOnlyBelow="sm"
          variant="ghost"
          size="sm"
          aria-label={decideLabel}
          data-testid="bulk-decide"
        >
          <Check className="h-4 w-4 sm:me-2" aria-hidden />
          <span className="sr-only sm:not-sr-only">{decideLabel}</span>
        </Button>
      }
    />
  ) : null

  const count = rejecting?.length ?? 0
  const dialogs = available ? (
    <ConfirmDialog
      open={rejecting !== null}
      onOpenChange={(o) => !o && setRejecting(null)}
      title={t(
        'assets.bulkDecision.rejectTitle',
        '{count, plural, one {Mark 1 asset as not ours?} other {Mark # assets as not ours?}}',
        { count }
      )}
      desc={t(
        'assets.bulkDecision.rejectDesc',
        'They leave the inventory, and scans never touch them or the names below them. They stay listed under Attack surface, Review, Not ours, where you can decide again.'
      )}
      confirmText={t(
        'assets.bulkDecision.rejectConfirm',
        '{count, plural, one {Mark 1 as not ours} other {Mark # as not ours}}',
        { count }
      )}
      isLoading={saving}
      handleConfirm={async () => {
        await apply(rejecting ?? [], 'rejected')
        setRejecting(null)
      }}
    />
  ) : null

  return { available, items, actions, dialogs, apply, saving }
}
