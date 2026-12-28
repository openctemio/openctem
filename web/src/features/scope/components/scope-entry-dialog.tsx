'use client'

/**
 * Add a scope entry, or request one (RFC-054 §6.1, S6).
 *
 * - A scope approver adds a permanent entry or a one-off that expires. It is
 *   active at once when the organization needs no approval, otherwise it
 *   waits for the other approvers. The API asks for step-up
 *   re-authentication; the shared client opens that dialog and retries.
 * - Anyone else with scope:write requests a one-off for one name or address,
 *   with a reason. A request authorizes nothing until an approver approves it.
 *
 * "What" takes one value or a pasted list (newline, comma or space separated):
 * a list shows a parsed preview and goes through the bulk endpoint in batches
 * of 200 (one step-up), with the Covers choice, duration and tier shared.
 *
 * The server decides everything shown here (status, approvals, refusals);
 * the dialog only explains it before the click.
 */

import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { BadgeCheck, Info, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import {
  createScopeTarget,
  createScopeTargetsBulk,
  invalidateScopeAndZonesCache,
  invalidateScopeCache,
  useScopeEntryImpact,
  useScopeReach,
  useScopeSettingsApi,
} from '../api/use-scope-api'
import type { ApiScopeTarget, ScopeTier } from '../api/scope-api.types'
import { extractRootDomain } from '@/features/assets/lib/domain-hierarchy'
import { VerifyDomainDialog } from '@/features/attack-surface/components/easm-verify-domain-dialog'
import {
  domainFor,
  useEASMVerifiedDomains,
} from '@/features/attack-surface/hooks/use-easm-verified-domains'
import { useLetters } from '@/features/scope-letters'
import { noFurtherNamesText } from '../lib/change-access'
import { scopeDuplicateOf, scopeErrorMessage, type ScopeDuplicate } from '../lib/scope-codes'
import {
  coversText,
  durationAllowed,
  durationPolicy,
  expiryDateFor,
  formatDay,
  patternForCoverage,
  resolveDuration,
  TIER_HINT,
  TIER_LABEL,
  TIER_TOOLS,
  wildcardApex,
  type DurationChoice,
} from '../lib/scope-entry'
import {
  itemsOf,
  MAX_LIST_VALUES,
  splitScopeValues,
  parseScopeList,
  removeInvalidScopeValues,
  removeScopeValue,
  submitScopeBatches,
  type BulkListOutcome,
} from '../lib/scope-list'
import { ScopeBulkResult } from './scope-bulk-result'
import { ScopeDurationField } from './scope-duration-field'
import { ScopeListPreview } from './scope-list-preview'
import { ScopeExistingNotice } from './scope-existing-notice'
import {
  ScopeSensorField,
  ScopeSensorTooWide,
  useResetSensorChoice,
  useScopeSensorChoice,
  useScopeSensorToast,
} from './scope-sensor-field'
import {
  detectScopeKind,
  REQUESTABLE_TARGET_TYPES,
  SCOPE_KIND_LABEL,
  SCOPE_KIND_PLACEHOLDER,
  scopeKindOf,
  ScopeTargetTypeSelect,
  type ScopeKind,
} from './scope-target-type'
import { formatDate } from '@/lib/app-locale'

export type ScopeEntryDuration = 'permanent' | 'one_off'
export type DomainCoverage = 'name' | 'subdomains'

export interface ScopeEntryDraft {
  target_type?: string
  pattern?: string
  duration?: ScopeEntryDuration
  days?: number
  reason?: string
  /** The tier the probe needs (a tier_exceeds fix). */
  tier?: ScopeTier
}

interface ScopeEntryDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Prefill, for example from a refusal's fix ("Allow for 7 days"). */
  draft?: ScopeEntryDraft
  onCreated?: (entry: ApiScopeTarget) => void
  /** Opens an existing entry on this page (the duplicate notice's Show it). */
  onShowExisting?: (href: string) => void
}

/** A single name or address: what a member may request. */
export function isSingleTarget(type: string, pattern: string): boolean {
  const p = pattern.trim()
  if (!p || p.includes('*') || p.includes('/') || p.includes(' ')) return false
  if (type === 'ip_address') return !p.includes('-')
  return (REQUESTABLE_TARGET_TYPES as string[]).includes(type)
}

/**
 * Coverage default by depth (research/53 §4.3): a registrable domain covers
 * every name below it; a deeper host covers only itself.
 */
export function defaultCoverage(name: string): DomainCoverage {
  const host = wildcardApex(name) || name.trim().toLowerCase().replace(/\.$/, '')
  if (!host) return 'subdomains'
  return extractRootDomain(host) === host ? 'subdomains' : 'name'
}

/** Approvals the new entry needs before it authorizes anything. */
export function approvalsForNew(opts: {
  canApprove: boolean
  effective: number
  tier: ScopeTier
  /**
   * Scope entries need approval (Strict scan approval, RFC-073 §6); unknown
   * counts as yes. Off and On: an approver's widening takes effect at once.
   */
  entriesNeedApproval?: boolean
}): number {
  const base = opts.canApprove ? opts.effective : Math.max(1, opts.effective)
  const t2Floor = opts.entriesNeedApproval ?? true
  return opts.tier === 't2' && t2Floor ? Math.max(1, base) : base
}

/** A file's text through FileReader, which every browser and the test DOM have. */
function readText(file: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '')
    reader.onerror = () => reject(reader.error)
    reader.readAsText(file)
  })
}

/** The largest list file the box reads (1 MB, far above 1,000 values). */
const MAX_LIST_FILE_BYTES = 1024 * 1024

export function ScopeEntryDialog({
  open,
  onOpenChange,
  draft,
  onCreated,
  onShowExisting,
}: ScopeEntryDialogProps) {
  const { t, locale } = useTranslation()
  const formId = useId()
  const canApprove = useHasPermission(Permission.ScopeApprove)
  const { data: settings, isLoading: settingsLoading } = useScopeSettingsApi(open)

  const oneOffPolicy = settings?.one_off_targets ?? 'admins_and_requests'
  const requestsAllowed = oneOffPolicy === 'admins_and_requests'

  // The kind is detected from what was typed; an override only when asked.
  const [override, setOverride] = useState<ScopeKind | null>(null)
  const [coverageTouched, setCoverageTouched] = useState(false)
  const [name, setName] = useState('')
  const [coverage, setCoverage] = useState<DomainCoverage>('subdomains')
  // null: the longest duration the policy allows, until the user picks one.
  const [durationPick, setDurationPick] = useState<DurationChoice | null>(null)
  const [tier, setTier] = useState<ScopeTier>('t1')
  const [tierTouched, setTierTouched] = useState(false)
  const [verifyDomain, setVerifyDomain] = useState<string | null>(null)
  // Read only while the dialog is open: the page keeps it mounted closed.
  const { domains: verifiedDomains, mutate: refreshDomains } = useEASMVerifiedDomains(open)
  const [reason, setReason] = useState('')
  const [description, setDescription] = useState('')
  // '' : the organization owns it; otherwise the letter that authorizes it.
  const [letterId, setLetterId] = useState('')
  const { data: letters } = useLetters(open)
  const usableLetters = useMemo(
    () => (letters ?? []).filter((l) => l.in_effect && !l.revoked_at),
    [letters]
  )
  // Why the last submit failed, shown above the buttons (DialogSubmitError),
  // with the server's request id to quote to support.
  const [failure, setFailure] = useState<{ message: string; requestId?: string } | null>(null)
  const error = failure?.message ?? null
  const setError = (message: string | null, cause?: unknown) => {
    const id = (cause as { requestId?: unknown } | null | undefined)?.requestId
    setFailure(
      message ? { message, requestId: typeof id === 'string' && id ? id : undefined } : null
    )
  }
  // The organization already has this pattern: which row, for the pattern sent.
  const [dup, setDup] = useState<{ row: ScopeDuplicate; pattern: string } | null>(null)
  const [saving, setSaving] = useState(false)
  // A pasted list that was sent: what happened to each value.
  const [outcome, setOutcome] = useState<BulkListOutcome | null>(null)

  // Reset on open, from the draft.
  useEffect(() => {
    if (!open) return
    const pattern = draft?.pattern ?? ''
    const apex = wildcardApex(pattern)
    const draftKind = scopeKindOf(draft?.target_type)
    setOverride(draftKind && draftKind !== detectScopeKind(pattern) ? draftKind : null)
    setName(apex || pattern)
    setCoverage(apex ? 'subdomains' : pattern ? 'name' : 'subdomains')
    setCoverageTouched(!!pattern)
    setDurationPick(
      draft?.duration === 'permanent'
        ? { kind: 'permanent' }
        : draft?.duration === 'one_off' && draft.days
          ? { kind: 'days', days: draft.days }
          : null
    )
    setTier(draft?.tier ?? 't1')
    setTierTouched(!!draft?.tier)
    setReason(draft?.reason ?? '')
    setDescription('')
    setError(null)
    setDup(null)
    setOutcome(null)
  }, [open, draft])

  // The default tier follows the organization's setting once it loads.
  useEffect(() => {
    if (open && !tierTouched && settings?.default_max_tier)
      setTier(settings.default_max_tier as ScopeTier)
  }, [open, tierTouched, settings?.default_max_tier])

  // Scope entries need approval only in Strict scan approval (RFC-073 §6);
  // unknown (still loading) counts as yes. In Off and On anyone who may add
  // entries adds them directly.
  const entriesNeedApproval = settings?.approval_policy?.entries_need_approval ?? true
  // In Strict a member's request is one name for a few days, never a
  // wildcard (RFC-054 §6.1).
  const isRequest = !canApprove && entriesNeedApproval
  const effectiveCoverage: DomainCoverage = isRequest ? 'name' : coverage

  // One value, or a pasted list when the text holds more than one distinct value.
  const parsed = useMemo(
    () => parseScopeList(name, coverage, { asRequest: isRequest }),
    [name, coverage, isRequest]
  )
  const multi = parsed.tooMany || parsed.rows.length > 1
  const listItems = useMemo(() => itemsOf(parsed.rows), [parsed.rows])
  const invalidCount = parsed.rows.filter((r) => r.issue).length
  const listHasDomain = parsed.rows.some((r) => r.kind === 'domain' && !r.issue)
  // The single value (a pasted duplicate counts once).
  const first = parsed.rows[0]?.raw ?? ''
  const one = multi ? '' : isRequest ? first : wildcardApex(first) || first

  const detected = detectScopeKind(one)
  const type: ScopeKind = override ?? detected ?? 'domain'
  const isDomain = !multi && type === 'domain'
  // A request keeps what was typed, so a wildcard is refused, not narrowed.
  const pattern = isDomain && !isRequest ? patternForCoverage(one, effectiveCoverage) : one
  // Intrusive (T2) entries follow the owner's limit, others the one-off one
  // (RFC-054 §12.4). Only what the policy allows can be picked; the default
  // is the longest allowed, never a forbidden value.
  const policy = durationPolicy(tier, settings, { isRequest })
  const duration = resolveDuration(durationPick, policy)
  const expiring = duration.kind === 'days'
  const expiryDays = duration.kind === 'days' ? duration.days : 0
  const needsReason = expiring || isRequest || tier === 't2'
  const approvals = approvalsForNew({
    canApprove: !isRequest,
    effective: settings?.effective_widening_approvals ?? 0,
    tier,
    entriesNeedApproval,
  })
  // Entry tier ceilings apply only in Strict scan approval (RFC-073 §6).
  const tierCeilings = settings?.approval_policy?.tier_ceilings ?? true

  const expiresOn = expiring ? formatDay(expiryDateFor(expiryDays), locale) : ''
  const summaryText = [
    ...(multi
      ? [t('scope.list.entries', '{count} entries', { count: listItems.length })]
      : one
        ? [coversText({ pattern, target_type: type }, t)]
        : []),
    expiring
      ? t('scope.entry.expiresOn', 'expires on {date}', { date: expiresOn })
      : t('scope.entry.permanent', 'permanent'),
  ].join(', ')
  // The summary is the title of its box: with nothing typed it is only the
  // duration, which then starts with a capital ("Permanent", not
  // "permanent"); a name or address at its start is never capitalised.
  const summary =
    multi || one ? summaryText : summaryText.charAt(0).toUpperCase() + summaryText.slice(1)

  // Domain proof (RFC-054 §8.1): only when the platform requires it, for
  // platform sensors and for intrusive probes on any sensor.
  const proofRoot = isDomain && one ? extractRootDomain(wildcardApex(pattern) || pattern) : ''
  const proofMode = settings?.active_proof ?? 'off'
  const proofNeeded = !!proofRoot && proofMode === 'platform_sensors'
  const proofRow = proofNeeded ? domainFor(proofRoot, verifiedDomains) : undefined
  const proofMissing = !multi && proofNeeded && proofRow?.status !== 'verified'

  // What the entry changes, before it is saved: the known assets it brings
  // into scans (one value only; a list shows its own preview).
  const fileRef = useRef<HTMLInputElement>(null)
  const applyName = (v: string) => {
    const vals = splitScopeValues(v)
    const apex = vals.length <= 1 ? wildcardApex(vals[0] ?? '') : ''
    // Typing "*.x" picks "x and every name below it".
    if (apex && !isRequest) {
      setName(apex)
      setCoverage('subdomains')
      setCoverageTouched(true)
    } else {
      setName(v)
      if (!coverageTouched) {
        if (vals.length <= 1) setCoverage(defaultCoverage(vals[0] ?? v))
        else if (vals.some((x) => wildcardApex(x))) setCoverage('subdomains')
      }
    }
    setError(null)
  }
  // A dropped or chosen list file joins the box as text, one value per line;
  // the same parser and preview check it, and nothing is sent until Add.
  const addFile = async (file: File) => {
    if (file.size > MAX_LIST_FILE_BYTES) {
      setError(t('scope.entry.fileTooBig', 'That file is over 1 MB. Paste fewer values.'))
      return
    }
    let text: string
    try {
      text = (await readText(file)).replace(/\r\n?/g, '\n').trim()
    } catch {
      setError(
        t('scope.entry.fileUnreadable', 'That file could not be read. Paste the values instead.')
      )
      return
    }
    if (!text) return
    applyName(name.trim() ? `${name.trim()}\n${text}` : text)
  }
  const impact = useScopeEntryImpact(type, pattern, open && !multi && !!one)
  // A private range also needs a sensor: asked here, once for a whole list.
  const singleItem = useMemo(() => [{ target_type: type, pattern }], [type, pattern])
  const reach = useScopeReach(multi ? listItems : singleItem, open && (multi || !!one))
  const sensor = useScopeSensorChoice(open && reach.missing)
  const sensorToast = useScopeSensorToast()
  useResetSensorChoice(open, sensor.setValue)

  const validate = (): string | null => {
    if (multi) {
      if (parsed.tooMany)
        return t(
          'scope.list.tooMany',
          'A list holds at most {max} values and this one has {count}. Split it and add it in parts.',
          { max: MAX_LIST_VALUES, count: parsed.total }
        )
      if (invalidCount > 0)
        return t(
          'scope.list.errInvalid',
          'Remove the values that are not recognised, or fix their spelling.'
        )
    } else if (!one) return t('scope.entry.errEmpty', 'Enter a name or address.')
    if (!multi && !override && !detected)
      return t(
        'scope.entry.errKind',
        'This is not a domain, IP address, IP range, URL, repository or cloud account. Pick its kind, or check the spelling.'
      )
    if (!multi && isRequest && !(REQUESTABLE_TARGET_TYPES as string[]).includes(type))
      return t('scope.error.REQUEST_MUST_BE_SINGLE')
    if (isRequest && !requestsAllowed) return t('scope.error.REQUEST_NOT_ALLOWED')
    if (!multi && isRequest && !isSingleTarget(type, pattern))
      return t('scope.error.REQUEST_MUST_BE_SINGLE')
    if (!durationAllowed(duration, policy))
      return tier === 't2'
        ? t('scope.error.INTRUSIVE_NEEDS_EXPIRY')
        : t('scope.error.ONE_OFF_DISABLED')
    if (needsReason && !reason.trim()) return t('scope.error.REASON_REQUIRED')
    if (sensor.unanswered)
      return t('scope.sensor.errPickOrLater', 'Choose the sensor that reaches it, or Choose later.')
    return null
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const problem = validate()
    if (problem) {
      setError(problem)
      return
    }
    setSaving(true)
    setError(null)
    if (multi) {
      try {
        const result = await submitScopeBatches(
          listItems,
          {
            reason: reason.trim() || undefined,
            max_tier: tier,
            ...(expiring ? { expires_in_days: expiryDays } : {}),
            ...(sensor.sensorId ? { sensor_id: sensor.sensorId } : {}),
          },
          createScopeTargetsBulk
        )
        await (sensor.sensorId ? invalidateScopeAndZonesCache() : invalidateScopeCache())
        setOutcome(result)
      } catch (err) {
        setError(scopeErrorMessage(t, err, t('scope.bulk.failed', 'Could not add to scope')), err)
      } finally {
        setSaving(false)
      }
      return
    }
    try {
      const entry = await createScopeTarget({
        target_type: type,
        pattern,
        description: description.trim() || undefined,
        reason: reason.trim() || undefined,
        max_tier: tier,
        ...(expiring ? { expires_in_days: expiryDays } : {}),
        ...(letterId
          ? { authorization_source: 'authorization_letter' as const, letter_id: letterId }
          : {}),
        ...(sensor.sensorId ? { sensor_id: sensor.sensorId } : {}),
      })
      await (sensor.sensorId ? invalidateScopeAndZonesCache() : invalidateScopeCache())
      if (entry?.status === 'active') {
        toast.success(
          t('scope.entry.toastActive', '{pattern} is in scope', { pattern: entry.pattern ?? '' })
        )
      } else if (isRequest) {
        toast.success(t('scope.entry.toastRequest', 'Request sent'), {
          description: t(
            'scope.entry.toastRequestHint',
            'A scope approver will review it. It authorizes nothing until then.'
          ),
        })
      } else {
        const n = entry?.approvals_required ?? approvals
        toast.success(
          t('scope.entry.toastPending', '{pattern} is waiting for approval', {
            pattern: entry?.pattern ?? pattern,
          }),
          {
            description: entry?.approval?.needs_full_access
              ? t(
                  'scope.entry.pendingFullAccessHint',
                  'Someone with access to all assets approves it before scans may use it.'
                )
              : n === 1
                ? t(
                    'scope.entry.toastPendingHint1',
                    'It needs 1 approval from another approver before scans may use it.'
                  )
                : t(
                    'scope.entry.toastPendingHintN',
                    'It needs {n} approvals from other approvers before scans may use it.',
                    { n }
                  ),
          }
        )
      }
      // Overlap warnings ("a superset of api.example.com") ride on the entry.
      for (const w of (entry as { warnings?: string[] } | undefined)?.warnings ?? [])
        toast.warning(w)
      sensorToast(entry?.sensor)
      if (entry) onCreated?.(entry)
      onOpenChange(false)
    } catch (err) {
      const row = scopeDuplicateOf(err)
      if (row) {
        setDup({ row, pattern })
        return
      }
      setError(
        scopeErrorMessage(t, err, t('scope.entry.errSave', 'Could not save the scope entry.')),
        err
      )
    } finally {
      setSaving(false)
    }
  }

  const title = isRequest
    ? t('scope.entry.titleRequest', 'Request access')
    : t('scope.entry.titleAdd', 'Add to scope')
  const blocked = isRequest && !settingsLoading && !requestsAllowed
  const unsentPatterns = outcome?.unsent.map((i) => i.pattern) ?? []

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {isRequest
              ? t(
                  'scope.entry.descRequest',
                  'Ask a scope approver to allow one name or address for a few days. Scans may use it only after it is approved.'
                )
              : t(
                  'scope.entry.descAdd',
                  'Say what your organization may probe. Exclusions still win over every entry.'
                )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          {blocked ? (
            <Alert>
              <Info className="h-4 w-4" />
              <AlertDescription>{t('scope.error.REQUEST_NOT_ALLOWED')}</AlertDescription>
            </Alert>
          ) : outcome ? (
            <div className="space-y-3">
              <ScopeBulkResult
                results={outcome.results}
                created={outcome.created}
                existing={outcome.existing}
                refused={outcome.refused}
                unsent={unsentPatterns}
              />
            </div>
          ) : (
            <form id={formId} onSubmit={submit} className="space-y-4">
              {dup && dup.pattern === pattern && (
                <ScopeExistingNotice
                  dup={dup.row}
                  pattern={dup.pattern}
                  onDone={() => onOpenChange(false)}
                  onShow={
                    onShowExisting
                      ? (href) => {
                          onOpenChange(false)
                          onShowExisting(href)
                        }
                      : undefined
                  }
                />
              )}

              <div className="space-y-2">
                <Label htmlFor={`${formId}-name`}>{t('scope.entry.what', 'What')}</Label>
                <Textarea
                  id={`${formId}-name`}
                  rows={multi ? 5 : 2}
                  value={name}
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="font-mono text-sm"
                  placeholder={SCOPE_KIND_PLACEHOLDER[type]}
                  onKeyDown={(e) => {
                    // Enter adds a line; Ctrl or Cmd with Enter sends the form.
                    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                      e.preventDefault()
                      e.currentTarget.form?.requestSubmit()
                    }
                  }}
                  onChange={(e) => applyName(e.target.value)}
                  onDragOver={(e) => {
                    if (e.dataTransfer.types.includes('Files')) e.preventDefault()
                  }}
                  onDrop={(e) => {
                    const file = e.dataTransfer.files?.[0]
                    if (!file) return
                    e.preventDefault()
                    void addFile(file)
                  }}
                />
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <span>{t('scope.entry.orFile', 'Or drop a .txt or .csv file here.')}</span>
                  <Button
                    type="button"
                    variant="link"
                    size="sm"
                    onClick={() => fileRef.current?.click()}
                  >
                    {t('scope.entry.chooseFile', 'Choose a file')}
                  </Button>
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".txt,.csv,text/plain,text/csv"
                    className="sr-only"
                    tabIndex={-1}
                    aria-hidden
                    onChange={(e) => {
                      const file = e.target.files?.[0]
                      e.target.value = ''
                      if (file) void addFile(file)
                    }}
                  />
                </div>
                {multi ? (
                  <ScopeListPreview
                    parsed={parsed}
                    onRemove={(row) =>
                      setName(removeScopeValue(name, row, coverage, { asRequest: isRequest }))
                    }
                    onRemoveInvalid={() =>
                      setName(removeInvalidScopeValues(name, coverage, { asRequest: isRequest }))
                    }
                  />
                ) : (
                  <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                    {override ? (
                      <>
                        <span>{t('scope.entry.kindColon', 'Kind:')}</span>
                        <ScopeTargetTypeSelect
                          value={override}
                          onValueChange={(v) => setOverride(v as ScopeKind)}
                          only={isRequest ? REQUESTABLE_TARGET_TYPES : undefined}
                          className="h-7 w-44 text-xs"
                          aria-label={t('scope.entry.kind', 'Kind')}
                        />
                        <button
                          type="button"
                          className="underline underline-offset-2 hover:text-foreground"
                          onClick={() => setOverride(null)}
                        >
                          {t('scope.entry.detect', 'Detect it')}
                        </button>
                      </>
                    ) : (
                      <>
                        <span aria-live="polite">
                          {one
                            ? detected
                              ? t('scope.entry.detected', 'Detected: {kind}', {
                                  kind: t(`scope.kind.${detected}`, SCOPE_KIND_LABEL[detected]),
                                })
                              : t('scope.entry.notRecognised', 'Kind not recognised')
                            : t(
                                'scope.entry.kindsHint',
                                'A domain, IP address, IP range, URL, repository or cloud account.'
                              )}
                        </span>
                        {one && (
                          <button
                            type="button"
                            className="underline underline-offset-2 hover:text-foreground"
                            onClick={() => setOverride(detected ?? 'domain')}
                          >
                            {detected
                              ? t('scope.entry.change', 'Change')
                              : t('scope.entry.pickKind', 'Pick the kind')}
                          </button>
                        )}
                      </>
                    )}
                  </div>
                )}
                {!multi && (
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'scope.list.hint',
                      'To add many at once, paste a list: one per line, or separated by commas or spaces. A spreadsheet column works.'
                    )}
                  </p>
                )}
              </div>

              {(isDomain || (multi && listHasDomain)) && !isRequest && (
                <fieldset className="space-y-2">
                  <legend className="text-sm font-medium">
                    {t('scope.entry.covers', 'Covers')}
                  </legend>
                  <RadioGroup
                    value={coverage}
                    onValueChange={(v) => {
                      setCoverage(v as DomainCoverage)
                      setCoverageTouched(true)
                    }}
                    className="gap-2"
                  >
                    <CoverageOption
                      value="subdomains"
                      title={
                        multi
                          ? t('scope.list.coverSub', 'Each domain and every name below it')
                          : t('scope.entry.coverSub', '{name} and every name below it', {
                              name: one || 'example.com',
                            })
                      }
                      hint={
                        multi
                          ? t(
                              'scope.list.coverSubHint',
                              'Pattern *.name for each domain. Add an exclusion of exactly a domain to leave it out.'
                            )
                          : t(
                              'scope.entry.coverSubHint',
                              'Pattern *.{name}. Add an exclusion of exactly the domain to leave it out.',
                              { name: one || 'example.com' }
                            )
                      }
                    />
                    <CoverageOption
                      value="name"
                      title={
                        multi
                          ? t('scope.list.coverName', 'Each domain only')
                          : t('scope.entry.coverName', '{name} only', {
                              name: one || 'example.com',
                            })
                      }
                      hint={t('scope.entry.coverNameHint', 'Names below it stay out of scope.')}
                    />
                  </RadioGroup>
                </fieldset>
              )}

              {reach.missing && <ScopeSensorField choice={sensor} />}
              {reach.tooWide && <ScopeSensorTooWide />}

              {!tierCeilings && (
                <p className="text-xs text-muted-foreground">
                  {t(
                    'scope.entry.noTierCeiling',
                    'An entry covers every probe: the scan intensity and the approval rules decide how hard its targets are scanned.'
                  )}
                </p>
              )}
              <div className={tierCeilings ? 'space-y-2' : 'hidden'}>
                <Label htmlFor={`${formId}-tier`}>
                  {t('scope.entry.tierLabel', 'Deepest probe allowed')}
                </Label>
                <Select
                  value={tier}
                  onValueChange={(v) => {
                    setTier(v as ScopeTier)
                    setTierTouched(true)
                    setError(null)
                  }}
                >
                  <SelectTrigger id={`${formId}-tier`} className="w-full sm:w-56">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(isRequest ? ['t0', 't1'] : ['t0', 't1', 't2']).map((k) => (
                      <SelectItem key={k} value={k}>
                        {t(`scope.tier.label.${k}`, TIER_LABEL[k])}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">
                  {t(`scope.tier.hint.${tier}`, TIER_HINT[tier])}{' '}
                  {t('scope.entry.tierTools', 'Runs: {tools}.', {
                    tools: t(`scope.tier.tools.${tier}`, TIER_TOOLS[tier]),
                  })}
                  {tier !== 't0' && ` ${t('scope.entry.tierBelow', 'Lower tiers are included.')}`}
                </p>
              </div>

              <ScopeDurationField
                policy={policy}
                value={duration}
                onChange={(c) => {
                  setDurationPick(c)
                  setError(null)
                }}
              />

              <div
                className="rounded-md border bg-muted/40 px-3 py-2 text-sm"
                aria-live="polite"
                data-testid="entry-outcome"
              >
                <p className="font-medium break-words">{summary}</p>
                <p className="text-muted-foreground">
                  {impact.needsFullAccess
                    ? t(
                        'scope.entry.outcomeFullAccess',
                        'Waits for approval by someone with access to all assets. Scans do not use it until then.'
                      )
                    : approvals > 0
                      ? isRequest
                        ? t(
                            'scope.entry.outcomeRequest',
                            'A scope approver reviews it. It authorizes nothing until approved.'
                          )
                        : approvals === 1
                          ? t(
                              'scope.entry.outcomeApproval1',
                              'Needs 1 approval from another approver; it authorizes nothing until then.'
                            )
                          : t(
                              'scope.entry.outcomeApprovalN',
                              'Needs {n} approvals from other approvers; it authorizes nothing until then.',
                              { n: approvals }
                            )
                      : t(
                          'scope.entry.outcomeNow',
                          'Takes effect at once. You may be asked to confirm your identity first.'
                        )}
                  {expiring &&
                    ` ${t('scope.entry.outcomeExpires', 'It stops on {date}.', { date: expiresOn })}`}
                </p>
                {!expiring && impact.discoveryLeftOff && (
                  <p className="text-muted-foreground" data-testid="entry-discovery-off">
                    {noFurtherNamesText(t, false)}
                  </p>
                )}
                {multi && settings?.change_access === 'none' && (
                  <p className="text-muted-foreground" data-testid="entry-list-limited">
                    {t(
                      'scope.entry.listLimited',
                      'You see only part of the assets. Patterns, networks and names you cannot see wait for approval by someone with access to all assets. Single names find no further names; an administrator can turn it on.'
                    )}
                  </p>
                )}
                {typeof impact.assetsEntering === 'number' && (
                  <p className="text-muted-foreground" data-testid="entry-impact">
                    {impact.assetsEntering > 0
                      ? t(
                          'scope.entry.impactEntering',
                          'Brings {count, plural, one {# known asset} other {# known assets}} into scans.',
                          { count: impact.assetsEntering }
                        )
                      : t('scope.entry.impactNone', 'No known asset is added now.')}
                  </p>
                )}
                {proofMissing && (
                  <div className="mt-2 flex flex-wrap items-center gap-2 border-t pt-2">
                    <p className="min-w-0 flex-1 text-xs text-muted-foreground">
                      {t(
                        'scope.entry.proofPlatform',
                        "Shared sensors also need proof that you control {domain}; your organization's sensors need this entry only.",
                        { domain: proofRoot }
                      )}
                    </p>
                    {!isRequest && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        className="h-7 px-2 text-xs"
                        onClick={() => setVerifyDomain(proofRoot)}
                      >
                        <BadgeCheck className="me-1 h-3.5 w-3.5" aria-hidden />
                        {t('scope.entry.verifyDomain', 'Verify domain')}
                      </Button>
                    )}
                  </div>
                )}
              </div>

              {!multi && usableLetters.length > 0 && (
                <div className="space-y-2">
                  <Label htmlFor={`${formId}-authority`}>
                    {t('scope.entry.authorizedBy', 'Authorized by')}
                  </Label>
                  <Select
                    value={letterId || 'ownership'}
                    onValueChange={(v) => setLetterId(v === 'ownership' ? '' : v)}
                  >
                    <SelectTrigger id={`${formId}-authority`} className="w-full sm:w-80">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ownership">
                        {t('scope.entry.ownership', 'Our organization owns it')}
                      </SelectItem>
                      {usableLetters.map((l) => (
                        <SelectItem key={l.id} value={l.id}>
                          {t('scope.entry.letter', 'Letter: {title} (until {date})', {
                            title: l.title,
                            date: formatDate(new Date(l.valid_until)),
                          })}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {letterId && (
                    <p className="text-xs text-muted-foreground">
                      {t(
                        'scope.entry.letterHint',
                        'The entry authorizes probes only while the letter is valid, and stops when it expires or is revoked.'
                      )}
                    </p>
                  )}
                </div>
              )}

              <div className="space-y-2">
                <Label htmlFor={`${formId}-reason`}>
                  {needsReason
                    ? t('scope.entry.reason', 'Reason')
                    : t('scope.entry.reasonOptional', 'Reason (optional)')}
                </Label>
                <Textarea
                  id={`${formId}-reason`}
                  rows={2}
                  value={reason}
                  maxLength={1000}
                  placeholder={t(
                    'scope.entry.reasonPlaceholder',
                    'Why may this be probed? For example: our domain, registrar account 123; pentest ticket OPS-12.'
                  )}
                  onChange={(e) => {
                    setReason(e.target.value)
                    setError(null)
                  }}
                />
                <p className="text-xs text-muted-foreground">
                  {t('scope.entry.auditKept', 'Kept in the audit log.')}
                </p>
              </div>

              {!isRequest && !multi && (
                <div className="space-y-2">
                  <Label htmlFor={`${formId}-desc`}>
                    {t('scope.entry.descOptional', 'Description (optional)')}
                  </Label>
                  <Input
                    id={`${formId}-desc`}
                    value={description}
                    maxLength={1000}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </div>
              )}
            </form>
          )}
        </DialogBody>

        <DialogSubmitError
          message={
            error ??
            (outcome?.error != null
              ? scopeErrorMessage(
                  t,
                  outcome.error,
                  t('scope.bulk.failed', 'Could not add to scope')
                )
              : null)
          }
          requestId={failure?.requestId}
        />

        <DialogFooter>
          {outcome ? (
            <>
              {unsentPatterns.length > 0 && (
                <Button
                  variant="outline"
                  onClick={() => {
                    setName(unsentPatterns.join('\n'))
                    setOutcome(null)
                  }}
                >
                  {t('scope.list.backToRest', 'Back to the values not sent')}
                </Button>
              )}
              <Button onClick={() => onOpenChange(false)}>{t('scope.list.done', 'Done')}</Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
                {t('common.cancel', 'Cancel')}
              </Button>
              {!blocked && (
                <Button type="submit" form={formId} disabled={saving || settingsLoading}>
                  {saving && <Loader2 className="h-4 w-4 animate-spin" />}
                  {multi
                    ? isRequest
                      ? t('scope.list.sendRequests', 'Send {count} requests', {
                          count: listItems.length,
                        })
                      : t('scope.bulk.title', 'Add {count} to scope', { count: listItems.length })
                    : isRequest
                      ? t('scope.entry.sendRequest', 'Send request')
                      : t('scope.entry.titleAdd', 'Add to scope')}
                </Button>
              )}
            </>
          )}
        </DialogFooter>
      </DialogContent>
      <VerifyDomainDialog
        domain={verifyDomain}
        existing={proofRow}
        onOpenChange={(o) => !o && setVerifyDomain(null)}
        onChanged={() => void refreshDomains()}
      />
    </Dialog>
  )
}

function CoverageOption({
  value,
  title,
  hint,
  disabled,
}: {
  value: string
  title: string
  hint: string
  disabled?: boolean
}) {
  const id = useId()
  return (
    <label
      htmlFor={id}
      className={cn(
        'flex cursor-pointer items-start gap-3 rounded-md border p-3 has-[[data-state=checked]]:border-primary has-[[data-state=checked]]:bg-primary/5',
        disabled && 'cursor-not-allowed opacity-60'
      )}
    >
      <RadioGroupItem id={id} value={value} disabled={disabled} className="mt-0.5" />
      <span className="min-w-0">
        <span className="block break-words text-sm font-medium">{title}</span>
        <span className="block text-xs text-muted-foreground">{hint}</span>
      </span>
    </label>
  )
}
