'use client'

/**
 * One answer of the scope gate per target (RFC-054 §6.4, §6.5): allowed and
 * through what, or refused with the reason and the fixes the caller may take.
 * The scan dialog's live preview and a refused scan (`TARGET_OUT_OF_SCOPE`,
 * `details.refused[]`) render through the same rows, so a refusal looks the
 * same wherever it comes from.
 *
 * The fixes come from the server, already narrowed to what the caller may
 * do (an approver gets "Allow for 7 days", a member "Request access"; a
 * member's request is labelled as what it is: a request only under Strict
 * scan approval, otherwise the entry applies at once). Each
 * button goes through the normal route: an entry the approver adds is
 * audited, needs step-up and may wait for approvals; nothing here grants
 * anything by itself.
 */

import { useState } from 'react'
import Link from '@/components/link'
import { CheckCircle2, CircleDashed, Loader2, ShieldAlert, XCircle } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { VerifyDomainDialog } from '@/features/attack-surface/components/easm-verify-domain-dialog'
import { assetDetailHref, isLinkableAssetId } from '@/features/findings/lib/asset-link'
import { safeInternalHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import { BreakText } from '@/features/shared/components/break-text'
import { Permission, useHasPermission } from '@/lib/permissions'
import { ScanZoneDialog } from '@/features/scan-zones/components/scan-zone-dialog'
import { zoneRangesOfTargets } from '../lib/zone-ranges'
import {
  approveScopeTarget,
  invalidateScopeCache,
  setScopeTargetActive,
  updateScopeTarget,
  useScopeAddMode,
} from '../api/use-scope-api'
import type { ApiScopeCheckResult, ApiScopeFix } from '../api/scope-api.types'
import { ScopeActionConfirm } from './scope-action-confirm'
import {
  scopeErrorMessage,
  scopeFixLabel,
  scopeRefusalLabel,
  scopeRefusalMessage,
  type Translate,
} from '../lib/scope-codes'
import { ScopeEntryDialog, type ScopeEntryDraft } from './scope-entry-dialog'
import { ScopePendingEntry } from './scope-pending-entry'
import { ScopeCheckPath } from './scope-check-path'
import { useScopeSettingsApi } from '../api/use-scope-api'

/** A refusal as `TARGET_OUT_OF_SCOPE` lists it in `details.refused[]`. */
export interface ScopeRefusal {
  target?: string
  code?: string
  message?: string
  rule?: { kind?: string; id?: string; pattern?: string }
  fixes?: ApiScopeFix[]
}

/**
 * The refused targets of an API error, when it is `TARGET_OUT_OF_SCOPE`
 * (or any error whose details carry `refused[]`); otherwise [].
 */
export function refusedFromError(err: unknown): ScopeRefusal[] {
  const details = (err as { details?: unknown } | null | undefined)?.details
  const refused = (details as { refused?: unknown } | null | undefined)?.refused
  if (!Array.isArray(refused)) return []
  return refused.filter(
    (r): r is ScopeRefusal =>
      !!r && typeof r === 'object' && typeof (r as ScopeRefusal).target === 'string'
  )
}

/** Where a link fix leads, or null for fixes that act in place. */
export function fixHref(fix: ApiScopeFix, rule?: ScopeRefusal['rule']): string | null {
  switch (fix.action) {
    case 'remove_exclusion':
      return '/scope?view=out'
    case 'review_asset':
      return rule?.kind === 'asset' && isLinkableAssetId(rule.id)
        ? assetDetailHref(rule.id)
        : '/attack-surface/review'
    case 'add_zone':
      // The zones tab with the Add zone form open (`?new=zone`).
      return '/sensors?tab=zones&new=zone'
    case 'raise_tier':
      return '/scope'
    default:
      return null
  }
}

/** Fixes with nothing to click: shown as a hint, not a button. */
const HINT_ONLY = new Set(['use_tenant_sensor', 'contact_support'])

interface ScopeFixButtonsProps {
  fixes: ApiScopeFix[]
  rule?: ScopeRefusal['rule']
  /** Called after a fix changed something (re-run the check). */
  onApplied?: () => void
  size?: 'sm' | 'xs'
}

export function ScopeFixButtons({ fixes, rule, onApplied, size = 'xs' }: ScopeFixButtonsProps) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState<ScopeEntryDraft | null>(null)
  const [verifyDomain, setVerifyDomain] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  // Approve, activate and renew change what scans may reach, so they ask first.
  const [pendingFix, setPendingFix] = useState<{ fix: ApiScopeFix; key: string } | null>(null)
  const hasRequest = fixes.some((f) => f.action === 'request_access')
  const { isRequest } = useScopeAddMode(hasRequest)

  if (fixes.length === 0) return null

  // Outside Strict a member's "request" is added at once: say so.
  const shown = (fix: ApiScopeFix): ApiScopeFix =>
    fix.action === 'request_access' && !isRequest ? { ...fix, action: 'allow_temporarily' } : fix

  const run = async (key: string, fn: () => Promise<unknown>, done: string) => {
    setBusy(key)
    try {
      await fn()
      await invalidateScopeCache()
      toast.success(done)
      onApplied?.()
    } catch (err) {
      toast.error(scopeErrorMessage(t, err, t('scope.fix.notSaved', 'The change was not saved.')))
    } finally {
      setBusy(null)
    }
  }

  const onFix = (fix: ApiScopeFix, key: string) => {
    switch (fix.action) {
      case 'add_entry':
        setDraft({ target_type: fix.target_type, pattern: fix.pattern, duration: 'permanent' })
        return
      case 'allow_temporarily':
      case 'request_access':
        setDraft({
          target_type: fix.target_type,
          pattern: fix.pattern,
          duration: 'one_off',
          days: fix.days,
          // A tier_exceeds fix names the tier the probe needs.
          tier: fix.tier === 't1' || fix.tier === 't2' ? fix.tier : undefined,
        })
        return
      case 'approve_entry':
      case 'activate_entry':
      case 'renew_entry':
        if (fix.id) setPendingFix({ fix, key })
        return
      case 'verify_domain':
        setVerifyDomain(fix.domain ?? fix.pattern ?? null)
        return
    }
  }

  const applyPending = async () => {
    if (!pendingFix) return
    const { fix, key } = pendingFix
    const id = fix.id!
    setPendingFix(null)
    if (fix.action === 'approve_entry')
      await run(key, () => approveScopeTarget(id), t('scope.fix.approved', 'Approval recorded'))
    else if (fix.action === 'activate_entry')
      await run(
        key,
        () => setScopeTargetActive(id, true),
        t('scope.fix.activated', 'Entry activated')
      )
    else
      await run(
        key,
        () => updateScopeTarget(id, { expires_in_days: fix.days ?? 7 }),
        t('scope.fix.renewed', 'Entry renewed')
      )
  }
  const pendingAction = pendingFix?.fix.action

  const btn = size === 'xs' ? 'h-7 px-2 text-xs' : undefined

  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5">
        {fixes.map((fix, i) => {
          const key = `${fix.action}-${i}`
          // Several fixes of one kind (add this IP, add the /24 around it):
          // name what each adds.
          const label =
            fix.pattern && fixes.filter((f) => f.action === fix.action).length > 1
              ? `${scopeFixLabel(t, shown(fix))}: ${fix.pattern}`
              : scopeFixLabel(t, shown(fix))
          if (HINT_ONLY.has(fix.action ?? '')) {
            return (
              <span key={key} className="text-xs text-muted-foreground">
                {label}
              </span>
            )
          }
          const href = safeInternalHref(fixHref(fix, rule))
          if (href) {
            return (
              <Button key={key} asChild size="sm" variant="outline" className={btn}>
                <Link href={href}>{label}</Link>
              </Button>
            )
          }
          return (
            <Button
              key={key}
              type="button"
              size="sm"
              variant={i === 0 ? 'default' : 'outline'}
              className={btn}
              disabled={busy !== null}
              onClick={() => onFix(fix, key)}
            >
              {busy === key && <Loader2 className="me-1 h-3 w-3 animate-spin" />}
              {label}
            </Button>
          )
        })}
      </div>
      <ScopeActionConfirm
        open={pendingFix !== null}
        onOpenChange={(o) => !o && setPendingFix(null)}
        kind={
          pendingAction === 'approve_entry'
            ? 'approve'
            : pendingAction === 'activate_entry'
              ? 'activate'
              : 'renew'
        }
        pattern={pendingFix?.fix.pattern}
        days={pendingFix?.fix.days}
        onConfirm={applyPending}
      />
      <ScopeEntryDialog
        open={draft !== null}
        draft={draft ?? undefined}
        onOpenChange={(o) => !o && setDraft(null)}
        onCreated={() => onApplied?.()}
      />
      <VerifyDomainDialog
        domain={verifyDomain}
        onOpenChange={(o) => !o && setVerifyDomain(null)}
        onChanged={() => onApplied?.()}
      />
    </>
  )
}

const english: Translate = (_key, fallback = '', vars = {}) =>
  fallback.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m))

/**
 * Where an allowed target's authority comes from, in words: an active scope
 * entry, a private target routed by its zone, or a Not decided target the
 * setting lets through. Any other kind reads as plain "Allowed".
 */
export function viaText(via: ApiScopeCheckResult['via'], t: Translate = english): string {
  if (!via) return t('scope.check.via.allowed', 'Allowed')
  const pattern = via.pattern ?? ''
  const verified = via.proof === 'verified'
  switch (via.kind) {
    case 'scope_target':
      return pattern
        ? verified
          ? t('scope.check.via.entryVerified', 'Allowed by {pattern}, verified', { pattern })
          : t('scope.check.via.entry', 'Allowed by {pattern}', { pattern })
        : t('scope.check.via.anEntry', 'Allowed by a scope entry')
    case 'internal':
      return t('scope.check.via.internal', 'Private target: routed by its scan zone')
    case 'undecided':
      return t('scope.check.via.undecided', 'Not decided: allowed by your setting')
    default:
      return t('scope.check.via.allowed', 'Allowed')
  }
}

/**
 * What a scan does with a target no entry covers: mixed when shared platform
 * sensors and the organization's own do different things, unknown until the
 * server says.
 */
export type NotDecidedMode = 'off' | 'low_impact' | 'full' | 'mixed' | 'unknown'

const NOT_DECIDED_LABEL: Record<NotDecidedMode, string> = {
  low_impact: 'Not decided: light checks only',
  off: 'Not decided: watched only',
  full: 'Not decided: full checks',
  mixed: 'Not decided: checks depend on the sensor',
  unknown: 'Not decided',
}

const NOT_DECIDED_HINT: Record<NotDecidedMode, string> = {
  low_impact: 'Found, in neither list. Light checks only. Add it to scope to test it fully.',
  off: 'Found, in neither list. Watched only, never scanned. Add it to scope to test it.',
  full: 'Found, in neither list. Full checks. Add it to scope to keep it tested.',
  mixed:
    'Found, in neither list. Shared platform sensors run light checks only. Your own sensors run full checks. Add it to scope to test it fully.',
  unknown: 'Found, in neither list. Add it to scope to test it.',
}

interface NotDecidedScans {
  own_sensors?: string
  platform_sensors?: string
}

const asMode = (v: string | undefined) =>
  v === 'off' || v === 'low_impact' || v === 'full' ? v : undefined

/** The mode in force, as the scope settings report it per kind of sensor. */
export function notDecidedMode(settings: unknown): NotDecidedMode {
  const scans = (settings as { not_decided_scans?: NotDecidedScans } | undefined)?.not_decided_scans
  const own = asMode(scans?.own_sensors)
  if (!own) return 'unknown'
  const platform = asMode(scans?.platform_sensors)
  return platform && platform !== own ? 'mixed' : own
}

/** Label and sentence for a target in neither list: never a refusal. */
export function notDecidedText(
  t: Translate,
  mode: NotDecidedMode
): { label: string; hint: string } {
  return {
    label: t(`scope.check.notDecidedLabel.${mode}`, NOT_DECIDED_LABEL[mode]),
    hint: t(`scope.check.notDecidedHint.${mode}`, NOT_DECIDED_HINT[mode]),
  }
}

/** What the check ran with, for what still blocks a pending entry. */
interface CheckContext {
  /** The probe tier the server checked at (`useScopeCheck().tier`). */
  probeTier?: number
  sensorPreference?: string
}

interface ScopeCheckRowProps extends CheckContext {
  /** A dry-run result, or a refusal from an error's details. */
  result: ApiScopeCheckResult | ScopeRefusal
  onApplied?: () => void
  className?: string
  /** Show the decision path under the answer ("Is it in scope?"). */
  path?: boolean
}

/** One target: allowed (and through what) or refused (why, and the fixes). */
export function ScopeCheckRow({
  result,
  onApplied,
  className,
  probeTier,
  sensorPreference,
  path = false,
}: ScopeCheckRowProps) {
  const { t } = useTranslation()
  // scope:read, the same permission the check needs; SWR shares one request.
  const { data: settings } = useScopeSettingsApi()
  const allowed = 'allowed' in result && result.allowed === true
  const target = result.target ?? ''
  const undecided = notDecidedText(t, notDecidedMode(settings))
  const pathView = path ? (
    <ScopeCheckPath
      result={{ ...result, allowed } as ApiScopeCheckResult}
      undecidedLabel={undecided.label}
    />
  ) : null
  if (allowed) {
    const r = result as ApiScopeCheckResult
    return (
      <li className={cn('flex min-w-0 items-start gap-2 py-1.5 text-sm', className)}>
        <CheckCircle2
          className="mt-0.5 h-4 w-4 shrink-0 text-success"
          aria-label={t('scope.check.allowed', 'Allowed')}
        />
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-2">
            <span className="break-all font-mono text-xs">{target}</span>
            {path && (
              <span className="text-xs font-medium">{t('scope.verdict.tested', 'Tested')}</span>
            )}
          </div>
          <p className="text-xs text-muted-foreground">
            {r.zone?.name
              ? t('scope.check.viaZone', '{via}, zone {zone}', {
                  via: viaText(r.via, t),
                  zone: r.zone.name,
                })
              : viaText(r.via, t)}
          </p>
          {pathView}
        </div>
      </li>
    )
  }
  const code = result.code
  if (code === 'no_entry') {
    // In neither list: automatic coverage still gives it what the Not
    // decided setting allows, so it is never shown as refused.
    const nd = undecided
    return (
      <li
        className={cn('flex min-w-0 items-start gap-2 py-1.5 text-sm', className)}
        data-testid="scope-check-not-decided"
      >
        <CircleDashed
          className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground"
          aria-label={t('scope.check.notDecided', 'Not decided')}
        />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-baseline gap-x-2">
            <span className="break-words font-mono text-xs">
              <BreakText>{target}</BreakText>
            </span>
            <span className="text-xs font-medium">{nd.label}</span>
          </div>
          <p className="text-xs text-muted-foreground">{nd.hint}</p>
          {pathView}
          <ScopeFixButtons fixes={result.fixes ?? []} rule={result.rule} onApplied={onApplied} />
        </div>
      </li>
    )
  }
  return (
    <li className={cn('flex min-w-0 items-start gap-2 py-1.5 text-sm', className)}>
      {code === 'deny_list' || code === 'invalid_target' || code === 'not_one_target' ? (
        <XCircle
          className="mt-0.5 h-4 w-4 shrink-0 text-destructive"
          aria-label={t('scope.check.refused', 'Refused')}
        />
      ) : (
        <ShieldAlert
          className="mt-0.5 h-4 w-4 shrink-0 text-warning"
          aria-label={t('scope.check.refused', 'Refused')}
        />
      )}
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <span className="break-all font-mono text-xs">{target}</span>
          <span className="text-xs font-medium">{scopeRefusalLabel(t, code)}</span>
        </div>
        <p className="text-xs text-muted-foreground">
          {scopeRefusalMessage(t, code, result.message)}
          {result.rule?.pattern ? ` (${result.rule.pattern})` : ''}
        </p>
        {pathView}
        {code === 'entry_pending' && result.rule?.id ? (
          // Who can approve, reminders and every other blocker; never an
          // Approve button for the person who asked.
          <ScopePendingEntry
            entryId={result.rule.id}
            probeTier={probeTier}
            sensorPreference={sensorPreference}
            onApplied={onApplied}
          />
        ) : (
          <ScopeFixButtons fixes={result.fixes ?? []} rule={result.rule} onApplied={onApplied} />
        )}
      </div>
    </li>
  )
}

interface ScopeRefusalPanelProps {
  refused: ScopeRefusal[]
  onApplied?: () => void
  className?: string
}

/**
 * A refused request (`TARGET_OUT_OF_SCOPE`) inside the dialog that sent it:
 * which targets, why, and the fixes, instead of one long toast. Private
 * targets refused because no scan zone covers them (`zone_none`, also the
 * details of a refused run, INTERNAL_TARGET_OUTSIDE_ZONES) get one step to
 * fix them all: create a zone with exactly those ranges. The zone API decides
 * again (sensors:zones:write); the button only shows to people who hold it.
 */
export function ScopeRefusalPanel({ refused, onApplied, className }: ScopeRefusalPanelProps) {
  const { t } = useTranslation()
  const canWriteZones = useHasPermission(Permission.ScanZonesWrite)
  const [zoneOpen, setZoneOpen] = useState(false)
  if (refused.length === 0) return null
  const zoneRanges = zoneRangesOfTargets(refused.filter((r) => r.code === 'zone_none'))
  return (
    <div
      role="alert"
      className={cn('rounded-md border border-warning/40 bg-warning/5 p-3', className)}
    >
      <p className="text-sm font-medium">
        {refused.length === 1
          ? t('scope.refusalPanel.headingOne')
          : t('scope.refusalPanel.headingMany', undefined, { count: refused.length })}
      </p>
      <p className="text-xs text-muted-foreground">{t('scope.error.TARGET_OUT_OF_SCOPE')}</p>
      <ScopeCheckList results={refused} onApplied={onApplied} className="mt-2" />
      {canWriteZones && zoneRanges.length > 0 && (
        <>
          <div className="mt-2" data-testid="refusal-create-zone">
            <Button type="button" size="sm" variant="outline" onClick={() => setZoneOpen(true)}>
              {t('scope.refusalPanel.createZone')}
            </Button>
            <p className="mt-1 text-xs text-muted-foreground">
              {t('scope.refusalPanel.createZoneHint')}
            </p>
          </div>
          <ScanZoneDialog
            open={zoneOpen}
            onOpenChange={setZoneOpen}
            initialRanges={zoneRanges}
            onSaved={() => onApplied?.()}
          />
        </>
      )}
    </div>
  )
}

/** One line for a toast: "promo.net: Not in scope; old.acme.io: Marked not ours". */
export function scopeRefusalSummary(
  t: (key: string, fallback?: string) => string,
  refused: ScopeRefusal[],
  max = 3
): string {
  const parts = refused.slice(0, max).map((r) => `${r.target}: ${scopeRefusalLabel(t, r.code)}`)
  if (refused.length > max) parts.push(`and ${refused.length - max} more`)
  return parts.join('; ')
}

interface ScopeCheckListProps extends CheckContext {
  results: (ApiScopeCheckResult | ScopeRefusal)[]
  onApplied?: () => void
  /** Show allowed targets too (default: refused only). */
  showAllowed?: boolean
  /** Rows shown before "and N more". */
  limit?: number
  className?: string
  /** Each row shows its decision path. */
  showPath?: boolean
}

/** Refused targets first, each with its fixes; allowed ones after (optional). */
export function ScopeCheckList({
  results,
  onApplied,
  showAllowed = false,
  limit = 50,
  className,
  probeTier,
  sensorPreference,
  showPath = false,
}: ScopeCheckListProps) {
  const { t } = useTranslation()
  const refused = results.filter((r) => !('allowed' in r && r.allowed))
  const allowed = showAllowed ? results.filter((r) => 'allowed' in r && r.allowed) : []
  const rows = [...refused, ...allowed]
  const shown = rows.slice(0, limit)
  if (rows.length === 0) return null
  return (
    <div className={className}>
      <ul className="divide-y" aria-label={t('scope.check.results', 'Scope check per target')}>
        {shown.map((r, i) => (
          <ScopeCheckRow
            key={`${r.target}-${i}`}
            result={r}
            onApplied={onApplied}
            probeTier={probeTier}
            sensorPreference={sensorPreference}
            path={showPath}
          />
        ))}
      </ul>
      {rows.length > shown.length && (
        <p className="pt-1 text-xs text-muted-foreground">
          {t('scope.check.more', 'and {count} more', { count: rows.length - shown.length })}
        </p>
      )}
    </div>
  )
}
