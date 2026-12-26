'use client'

/**
 * Put something out of scope (RFC-054 §6.2): an exclusion scans never touch,
 * even inside an in-scope entry. In the Strict scan approval mode a new
 * exclusion waits for another approver (the requester cannot approve their
 * own), so a single account cannot hide a system from scans unnoticed; in Off
 * and On it applies at once and is audited (RFC-073 §6). The dialog follows
 * the organization's setting and the status the API returns. Kind is detected from the pattern; `*.x`
 * covers x and every name below it, as for entries.
 *
 * "Only a path" turns it into a web rule (RFC-056 §5): the hosts stay in
 * scope and only requests under the path prefix (for the chosen methods,
 * empty: every method) are blocked. Its testing mode starts Blocked.
 */

import { useEffect, useId, useState } from 'react'
import { AlertTriangle, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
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
import { Input } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { useDebounce } from '@/hooks/use-debounce'
import {
  createScopeExclusion,
  invalidateScopeCache,
  useScopeSettingsApi,
} from '../api/use-scope-api'
import { scopeDuplicateOf, scopeErrorMessage, type ScopeDuplicate } from '../lib/scope-codes'
import { exclusionWaitText } from '../lib/change-access'
import { whoApprovesText } from '../lib/exclusion-outcome'
import { criticalClosuresOf, previewExclusions } from '@/features/assets/api/triage-api'
import { SCOPE_EXCLUSION_KINDS, scopeExclusionKindLabel } from '../lib/exclusion-kind'
import type { ScopeExclusionKind } from '../api/scope-api.types'
import { ScopeExistingNotice } from './scope-existing-notice'
import { RuleSuggestions } from '@/features/shared/components/rule-suggestions'
import { coversText } from '../lib/scope-entry'
import {
  HTTP_METHODS,
  methodsText,
  pathPrefixProblem,
  STATE_CHANGING_METHODS,
} from '../lib/path-exclusion'
import {
  detectScopeKind,
  EXCLUSION_KINDS,
  SCOPE_KIND_LABEL,
  SCOPE_KIND_PLACEHOLDER,
  ScopeTargetTypeSelect,
  type ScopeKind,
} from './scope-target-type'

const MAX_DAYS = 365

/** A suggested exclusion: something a person already marked as not ours. */
interface ExclusionSuggestion {
  pattern: string
  kind: ScopeExclusionKind
}

/** An ISO time n days from now (an event-time helper, not render). */
export function daysFromNow(n: number, now: number = Date.now()): string {
  return new Date(now + n * 86_400_000).toISOString()
}

interface ScopeExclusionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Opens an existing exclusion on this page (the duplicate notice's Show it). */
  onShowExisting?: (href: string) => void
  /**
   * Opens prefilled, as "No longer ours" on a scope entry does: the pattern
   * (for a domain, `*.root`: the root and every name under it) and the kind.
   */
  initial?: { pattern: string; kind: ScopeExclusionKind; reason?: string }
  /** Called once the exclusion is saved (before the dialog closes). */
  onCreated?: () => void
}

export function ScopeExclusionDialog({
  open,
  onOpenChange,
  onShowExisting,
  initial,
  onCreated,
}: ScopeExclusionDialogProps) {
  const { t } = useTranslation()
  const id = useId()
  const { data: settings } = useScopeSettingsApi(open)
  // Exclusions need review only in Strict scan approval; unknown counts as yes.
  const needsReview = settings?.approval_policy?.entries_need_approval ?? true
  const [what, setWhat] = useState('')
  const [override, setOverride] = useState<ScopeKind | null>(null)
  const [reason, setReason] = useState('')
  const [exclusionKind, setExclusionKind] = useState<ScopeExclusionKind>('do_not_scan')
  const [days, setDays] = useState('')
  const [pathOnly, setPathOnly] = useState(false)
  const [pathPrefix, setPathPrefix] = useState('')
  const [methods, setMethods] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  // The organization already has this pattern: which row, for the pattern sent.
  const [dup, setDup] = useState<{ row: ScopeDuplicate; pattern: string } | null>(null)
  const [saving, setSaving] = useState(false)
  // The server refused to close critical, P0 or KEV findings without a
  // confirm: how many, and whether the person confirmed.
  const [critical, setCritical] = useState<number | null>(null)
  const [criticalConfirmed, setCriticalConfirmed] = useState(false)

  useEffect(() => {
    if (!open) return
    setPathOnly(false)
    setPathPrefix('')
    setMethods([])
    setWhat(initial?.pattern ?? '')
    setOverride(null)
    setReason(initial?.reason ?? '')
    setExclusionKind(initial?.kind ?? 'do_not_scan')
    setDays('')
    setError(null)
    setDup(null)
    setCritical(null)
    setCriticalConfirmed(false)
  }, [open, initial])

  // Another pattern or kind needs its own confirm.
  useEffect(() => {
    setCritical(null)
    setCriticalConfirmed(false)
  }, [what, exclusionKind, days])

  const detected = detectScopeKind(what)
  const kind: ScopeKind = override ?? detected ?? 'domain'
  const pattern = what.trim()
  const n = days.trim() ? Math.round(Number(days)) : 0

  // A URL of a whole site keeps web tools off the whole host: say how many
  // more targets that is before it is saved.
  const site = useDebounce(open && !pathOnly && kind === 'url' ? pattern : '', 400)
  const [siteTargets, setSiteTargets] = useState<{ pattern: string; count: number } | null>(null)
  useEffect(() => {
    if (!site) return
    let stale = false
    previewExclusions([{ exclusion_type: 'url', pattern: site }])
      .then((res) => {
        const item = res?.items?.[0]
        if (!stale)
          setSiteTargets(item?.whole_site ? { pattern: site, count: item.site_targets ?? 0 } : null)
      })
      // Only a hint: saving works without it.
      .catch(() => {
        if (!stale) setSiteTargets(null)
      })
    return () => {
      stale = true
    }
  }, [site])

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (pathOnly) {
      const host = pattern || '*'
      const hostKind = host === '*' ? 'domain' : detectScopeKind(host)
      if (hostKind !== 'domain' && hostKind !== 'url')
        return setError(
          t(
            'scope.exclusion.err.pathHost',
            'A path rule applies to hosts: enter a domain, *.domain, a URL origin or leave it empty for every host.'
          )
        )
      const problem = pathPrefixProblem(pathPrefix, t)
      if (problem) return setError(problem)
    } else if (!pattern)
      return setError(t('scope.exclusion.err.empty', 'Enter what scans must never touch.'))
    if (!pathOnly && !override && !detected)
      return setError(
        t(
          'scope.exclusion.err.kind',
          'This is not a domain, IP address, IP range, URL or repository. Pick its kind.'
        )
      )
    if (!pathOnly && !(EXCLUSION_KINDS as string[]).includes(kind))
      return setError(
        t(
          'scope.exclusion.err.kinds',
          'Exclusions cover domains, addresses, URLs and repositories.'
        )
      )
    if (!reason.trim())
      return setError(
        t(
          'scope.exclusion.err.reason',
          'Say why scans must skip it. The reason is kept in the audit log.'
        )
      )
    if (days.trim() && (!Number.isFinite(n) || n < 1 || n > MAX_DAYS))
      return setError(
        t('scope.exclusion.err.days', 'Days must be between 1 and {max}.', { max: MAX_DAYS })
      )
    setSaving(true)
    setError(null)
    try {
      const ex = await createScopeExclusion({
        ...(pathOnly
          ? {
              exclusion_type: 'path',
              pattern: pattern || '*',
              path_prefix: pathPrefix.trim(),
              ...(methods.length > 0 ? { methods } : {}),
            }
          : { exclusion_type: kind, pattern, kind: exclusionKind }),
        reason: reason.trim(),
        ...(critical !== null && criticalConfirmed ? { confirm_critical: true } : {}),
        ...(n > 0 ? { expires_at: daysFromNow(n) } : {}),
      })
      onCreated?.()
      await invalidateScopeCache()
      const label = pathOnly ? `${pattern || '*'}${pathPrefix.trim()}` : pattern
      toast[ex?.status === 'active' ? 'success' : 'warning'](
        ex?.status === 'active'
          ? t('scope.exclusion.toastActive', '{label} is out of scope', { label })
          : t('scope.exclusion.toastPending', 'Not in effect yet: {label}', { label }),
        ex?.status === 'active'
          ? undefined
          : {
              description: [
                ex?.needs_full_access
                  ? exclusionWaitText(t, ex)
                  : t(
                      'scope.exclusion.toastPendingHint',
                      'Scans can still reach it until somebody approves.'
                    ),
                whoApprovesText(t, ex?.approval),
              ]
                .filter(Boolean)
                .join(' '),
            }
      )
      onOpenChange(false)
    } catch (err) {
      const row = scopeDuplicateOf(err)
      if (row) {
        setDup({ row, pattern })
        return
      }
      const count = criticalClosuresOf(err)
      if (count !== null) {
        setCritical(count)
        setCriticalConfirmed(false)
        return
      }
      setError(
        scopeErrorMessage(t, err, t('scope.exclusion.err.add', 'Could not add the exclusion.'))
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('scope.exclusion.dialog.title', 'Put out of scope')}</DialogTitle>
          <DialogDescription>
            {t(
              'scope.exclusion.dialog.description',
              'Scans never touch what you list here, even inside an in-scope entry: fragile production hosts, partners’ systems, payment gateways.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <form id={id} onSubmit={submit} className="space-y-4">
            {/* Only what a person already marked as not ours is suggested;
                Use fills the form, nothing is out of scope until it is saved. */}
            <RuleSuggestions<ExclusionSuggestion>
              kind="scope-exclusion"
              enabled={open && !initial}
              onUse={(sg) => {
                setPathOnly(false)
                setWhat(sg.rule.pattern)
                setOverride(null)
                setExclusionKind(sg.rule.kind)
                setReason(
                  t('scope.exclusion.suggestedReason', 'Marked as not ours in the asset list.')
                )
                setError(null)
              }}
            />
            {critical !== null && (
              <div
                role="alert"
                className="space-y-2 rounded-md bg-destructive/10 px-3 py-2 text-sm"
                data-testid="exclusion-critical"
              >
                <p className="font-medium text-destructive">
                  {t(
                    'scope.exclusion.critical.title',
                    'This closes {count} open critical, P0 or known exploited (KEV) findings as out of scope, not fixed',
                    { count: critical }
                  )}
                </p>
                <p>
                  {t(
                    'scope.exclusion.critical.hint',
                    'If it is still yours, choose Do not scan instead: its findings stay open.'
                  )}
                </p>
                <label className="flex items-start gap-2">
                  <Checkbox
                    checked={criticalConfirmed}
                    onCheckedChange={(v) => setCriticalConfirmed(v === true)}
                    aria-label={t(
                      'scope.exclusion.critical.confirm',
                      'I confirm it is not ours or gone, and its critical findings close unfixed'
                    )}
                    data-testid="exclusion-critical-confirm"
                  />
                  <span>
                    {t(
                      'scope.exclusion.critical.confirm',
                      'I confirm it is not ours or gone, and its critical findings close unfixed'
                    )}
                  </span>
                </label>
              </div>
            )}
            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive"
              >
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}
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
              <Label htmlFor={`${id}-what`}>{t('scope.exclusion.dialog.what', 'What')}</Label>
              <Input
                id={`${id}-what`}
                value={what}
                autoComplete="off"
                spellCheck={false}
                placeholder={
                  pathOnly
                    ? t(
                        'scope.exclusion.dialog.hostPlaceholder',
                        '*.example.com (empty: every host)'
                      )
                    : SCOPE_KIND_PLACEHOLDER[kind]
                }
                onChange={(e) => {
                  setWhat(e.target.value)
                  setError(null)
                }}
              />
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                {pathOnly ? (
                  <span>
                    {t(
                      'scope.exclusion.dialog.hostHint',
                      'The hosts the path rule applies to; they stay in scope.'
                    )}
                  </span>
                ) : override ? (
                  <>
                    <span>{t('scope.exclusion.dialog.kindColon', 'Kind:')}</span>
                    <ScopeTargetTypeSelect
                      value={override}
                      onValueChange={(v) => setOverride(v as ScopeKind)}
                      only={EXCLUSION_KINDS}
                      className="h-7 w-44 text-xs"
                      aria-label={t('scope.kindPlaceholder', 'Kind')}
                    />
                  </>
                ) : (
                  <>
                    <span aria-live="polite">
                      {pattern
                        ? detected
                          ? t(
                              'scope.exclusion.dialog.detected',
                              'Detected: {kind}, covers {what}',
                              {
                                kind: t(`scope.kind.${detected}`, SCOPE_KIND_LABEL[detected]),
                                what: coversText({ pattern, target_type: detected }, t),
                              }
                            )
                          : t('scope.exclusion.dialog.notRecognized', 'Kind not recognized')
                        : t(
                            'scope.exclusion.dialog.whatHint',
                            'A domain (*.x covers x and every name below it), IP address or range, URL or repository.'
                          )}
                    </span>
                    {pattern && (
                      <button
                        type="button"
                        className="underline underline-offset-2 hover:text-foreground"
                        onClick={() => setOverride(detected ?? 'domain')}
                      >
                        {detected
                          ? t('scope.exclusion.dialog.change', 'Change')
                          : t('scope.exclusion.dialog.pickKind', 'Pick the kind')}
                      </button>
                    )}
                  </>
                )}
              </div>
              {!pathOnly && kind === 'url' && siteTargets?.pattern === pattern && (
                <p className="text-xs text-muted-foreground" data-testid="exclusion-site-targets">
                  {t('scope.exclusion.dialog.siteTargets', undefined, { count: siteTargets.count })}
                </p>
              )}
              {!pathOnly && pattern && (kind === 'domain' || kind === 'repository') && (
                <p className="text-xs text-muted-foreground">
                  {t(
                    'scope.exclusion.dialog.otherNames',
                    'Assets that had this name before are left out too.'
                  )}
                </p>
              )}
            </div>
            <div className="space-y-3 rounded-md border p-3">
              <div className="flex items-start gap-2">
                <Checkbox
                  id={`${id}-path`}
                  checked={pathOnly}
                  onCheckedChange={(v) => {
                    setPathOnly(v === true)
                    setError(null)
                  }}
                  className="mt-0.5"
                />
                <Label htmlFor={`${id}-path`} className="flex-col items-start gap-0.5 font-normal">
                  <span className="block font-medium">
                    {t('scope.exclusion.dialog.onlyPath', 'Only a path')}
                  </span>
                  <span className="block text-xs text-muted-foreground">
                    {t(
                      'scope.exclusion.dialog.onlyPathHint',
                      'Block requests under a path (for example /admin or /api/payments) and keep the rest of the host in scope.'
                    )}
                  </span>
                </Label>
              </div>
              {pathOnly && (
                <>
                  <div className="space-y-2">
                    <Label htmlFor={`${id}-prefix`}>
                      {t('scope.exclusion.dialog.pathPrefix', 'Path prefix')}
                    </Label>
                    <Input
                      id={`${id}-prefix`}
                      value={pathPrefix}
                      autoComplete="off"
                      spellCheck={false}
                      placeholder="/admin"
                      onChange={(e) => {
                        setPathPrefix(e.target.value)
                        setError(null)
                      }}
                    />
                    <p className="text-xs text-muted-foreground">
                      {t(
                        'scope.exclusion.dialog.pathPrefixHint',
                        'Covers the path and everything below it. * stands for one whole segment.'
                      )}
                    </p>
                  </div>
                  <fieldset className="space-y-2">
                    <legend className="text-sm font-medium">
                      {t('scope.exclusion.dialog.methodsBlocked', 'Methods blocked')}
                    </legend>
                    <div className="flex flex-wrap gap-x-4 gap-y-2">
                      {HTTP_METHODS.map((m) => (
                        <label key={m} className="flex items-center gap-1.5 text-sm">
                          <Checkbox
                            checked={methods.includes(m)}
                            onCheckedChange={(v) =>
                              setMethods((cur) =>
                                v === true ? [...cur, m] : cur.filter((x) => x !== m)
                              )
                            }
                          />
                          {m}
                        </label>
                      ))}
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {t('scope.exclusion.dialog.methodsNow', 'Now: {methods}.', {
                        methods: methodsText(methods, t),
                      })}{' '}
                      <button
                        type="button"
                        className="underline underline-offset-2 hover:text-foreground"
                        onClick={() => setMethods(STATE_CHANGING_METHODS)}
                      >
                        {t('scope.exclusion.dialog.blockState', 'Block only what changes state')}
                      </button>{' '}
                      {t(
                        'scope.exclusion.dialog.blockStateTail',
                        'so read-only checks still run there.'
                      )}
                    </p>
                  </fieldset>
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'scope.exclusion.dialog.testingNote',
                      'Testing starts Blocked. An exclusion approver can later allow read-only or full testing for a limited time.'
                    )}
                  </p>
                </>
              )}
            </div>
            {!pathOnly && (
              <div className="space-y-2">
                <Label htmlFor={`${id}-kind`}>{t('scope.exclusion.kind.label', 'Why')}</Label>
                <Select
                  value={exclusionKind}
                  onValueChange={(v) => setExclusionKind(v as ScopeExclusionKind)}
                >
                  <SelectTrigger id={`${id}-kind`} className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {SCOPE_EXCLUSION_KINDS.map((k) => (
                      <SelectItem key={k} value={k}>
                        {scopeExclusionKindLabel(t, k)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground" data-testid="exclusion-kind-effect">
                  {exclusionKind === 'do_not_scan'
                    ? t('scope.exclusion.kind.keepHint', 'Scans stop. Findings stay open.')
                    : t(
                        'scope.exclusion.kind.closeHint',
                        'Scans stop. Without an end date, the open findings of what it matches close as "Asset out of scope"; lifting it reopens them.'
                      )}
                </p>
              </div>
            )}
            <div className="space-y-2">
              <Label htmlFor={`${id}-reason`}>{t('scope.exclusion.dialog.reason', 'Reason')}</Label>
              <Textarea
                id={`${id}-reason`}
                rows={2}
                maxLength={1000}
                value={reason}
                placeholder={t(
                  'scope.exclusion.dialog.reasonPlaceholder',
                  'Why must scans never touch it? For example: payment gateway, PCI change freeze.'
                )}
                onChange={(e) => {
                  setReason(e.target.value)
                  setError(null)
                }}
              />
              <p className="text-xs text-muted-foreground">
                {t('scope.exclusion.dialog.reasonHint', 'Required. Kept in the audit log.')}
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor={`${id}-days`}>
                {t('scope.exclusion.dialog.days', 'Ends after (days, optional)')}
              </Label>
              <Input
                id={`${id}-days`}
                type="number"
                min={1}
                max={MAX_DAYS}
                value={days}
                onChange={(e) => setDays(e.target.value)}
                className="w-28"
              />
              <p className="text-xs text-muted-foreground">
                {t('scope.exclusion.dialog.daysHint', 'Empty: until someone lifts it.')}
              </p>
            </div>
            <p className="rounded-md border bg-muted/40 px-3 py-2 text-sm text-muted-foreground">
              {needsReview
                ? t(
                    'scope.exclusion.outcomeReview',
                    'Another approver must approve it before scans start skipping it.'
                  )
                : t(
                    'scope.exclusion.outcomeNow',
                    'It applies at once: scans skip it. It is kept in the audit log, and anyone who manages scope can lift it later.'
                  )}
            </p>
          </form>
        </DialogBody>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button
            type="submit"
            form={id}
            disabled={saving || (critical !== null && !criticalConfirmed)}
          >
            {saving && <Loader2 className="h-4 w-4 animate-spin" />}
            {needsReview
              ? t('scope.exclusion.submitRequest', 'Request exclusion')
              : t('scope.exclusion.submitAdd', 'Add exclusion')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
