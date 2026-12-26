'use client'

/**
 * Changing several scope entries at once, in the shared bulk bar.
 *
 * Every change first says what it does to scans ("Removes 37 assets from
 * scans"), counted by the server over the assets the person can see, and
 * then runs as one request: each entry goes through the same rules as a
 * change of that one entry (approvals, the CI trust that manages it), and a
 * change that widens testing asks for re-authentication once for the batch
 * (the shared client). Entries that did not change are listed with the
 * server's reason. Entries a CI trust manages cannot be selected: they change
 * through the trust.
 */

import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { toast } from 'sonner'
import {
  Ban,
  CalendarClock,
  Download,
  Gauge,
  Power,
  PowerOff,
  Tag as TagIcon,
  Tags,
  Trash2,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import type { ActionMenuEntry } from '@/components/ui/action-menu'
import { useTranslation } from '@/context/i18n-provider'
import type { DataTableBulk, DataTableSelection } from '@/features/shared'
import { buildCsv, downloadCsv } from '@/hooks/use-csv-export'
import { Permission, useHasPermission } from '@/lib/permissions'
import { createExclusions, type ExclusionItem } from '@/features/assets/api/triage-api'
import {
  bulkDeleteScopeTargets,
  bulkScopeTargetAction,
  fetchMatchingScopeTargets,
  invalidateScopeCache,
  MAX_BULK_ENTRIES,
  previewBulkScopeTargets,
} from '../api/use-scope-api'
import type {
  ApiBulkScopeTargetActionResult,
  ApiBulkScopeTargetPreview,
  ApiScopeTarget,
  BulkScopeTargetActionInput,
  BulkScopeTargetPreviewAction,
  ScopeTargetFilters,
} from '../api/scope-api.types'
import { noLongerOursPattern } from '../lib/exclusion-kind'
import { exclusionNotice } from '../lib/exclusion-outcome'
import { scopeErrorMessage, scopeErrorText } from '../lib/scope-codes'
import { authorizedByText, ciTrustManaged, entryStatus, TIER_LABEL } from '../lib/scope-entry'

/** The bulk actions of the entry list. */
export type ScopeBulkKind =
  | 'activate'
  | 'deactivate'
  | 'exclude'
  | 'set_max_tier'
  | 'set_expiry'
  | 'add_tags'
  | 'remove_tags'
  | 'delete'

/** The impact each action is previewed with (none: it moves no asset). */
const PREVIEW_OF: Partial<Record<ScopeBulkKind, BulkScopeTargetPreviewAction>> = {
  activate: 'activate',
  deactivate: 'deactivate',
  exclude: 'exclude',
  delete: 'delete',
}

/** The impact sentence of a preview, or undefined while it loads. */
export function impactText(
  t: (k: string, fallback: string, v?: Record<string, string | number>) => string,
  p: ApiBulkScopeTargetPreview | undefined | null,
  action: BulkScopeTargetPreviewAction
): string | undefined {
  if (!p) return undefined
  if (p.unknown) return t('scope.entryBulk.impact.unknown', 'Too many assets to count right now.')
  if (action === 'activate') {
    const n = p.assets_entering ?? 0
    return n > 0
      ? t(
          'scope.entryBulk.impact.adds',
          'Adds {count, plural, one {# asset} other {# assets}} to scans.',
          { count: n }
        )
      : t('scope.entryBulk.impact.addsNone', 'Adds no assets to scans.')
  }
  const n = p.assets_leaving ?? 0
  return n > 0
    ? t(
        'scope.entryBulk.impact.removes',
        'Removes {count, plural, one {# asset} other {# assets}} from scans.',
        { count: n }
      )
    : t('scope.entryBulk.impact.removesNone', 'Removes no assets from scans.')
}

/** The entries' CSV: what each covers, its state and why it exists. */
export function scopeEntriesCsv(rows: ApiScopeTarget[]): string {
  return buildCsv(
    ['pattern', 'kind', 'status', 'max_tier', 'expires_at', 'tags', 'authorized_by', 'reason'],
    rows.map((e) => [
      e.pattern ?? '',
      e.target_type ?? '',
      entryStatus(e),
      e.max_tier ?? '',
      e.expires_at ?? '',
      (e.tags ?? []).join(' '),
      authorizedByText(e),
      e.reason || e.description || '',
    ])
  )
}

interface Pending {
  kind: ScopeBulkKind
  rows: ApiScopeTarget[]
}

/**
 * The entry list's bulk selection: the table's `bulk` (absent without
 * scope:write or scope:delete: no checkbox column), the dialogs to render
 * once, and `resetKey` to clear the checkboxes.
 */
export function useScopeEntriesBulk({
  total,
  filters,
  needsApproval,
}: {
  /** How many entries the list's filters match. */
  total: number
  /** The list's filters (for "select all that match"). */
  filters: Omit<ScopeTargetFilters, 'page' | 'per_page' | 'include'>
  /** Widening entries wait for approvals (Strict scan approval). */
  needsApproval: boolean
}): { bulk: DataTableBulk<ApiScopeTarget> | undefined; dialogs: ReactNode; resetKey: number } {
  const { t } = useTranslation()
  const canWrite = useHasPermission(Permission.ScopeWrite)
  const canDelete = useHasPermission(Permission.ScopeDelete)
  const [selection, setSelection] = useState<DataTableSelection<ApiScopeTarget> | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)
  const [resetKey, setResetKey] = useState(0)

  // The selected rows: the checked ones, or every match (read up to the
  // server's limit) when "all that match" is chosen.
  const resolveRows = useCallback(async (): Promise<ApiScopeTarget[]> => {
    if (!selection) return []
    if (selection.kind === 'ids') return selection.rows
    const all = await fetchMatchingScopeTargets(filters, MAX_BULK_ENTRIES)
    return all.filter((e) => !ciTrustManaged(e))
  }, [selection, filters])

  const open = useCallback(
    async (kind: ScopeBulkKind) => {
      try {
        const rows = await resolveRows()
        if (rows.length === 0) return
        setPending({ kind, rows })
      } catch (err) {
        toast.error(
          scopeErrorMessage(t, err, t('scope.entryBulk.readFailed', 'Could not read the entries.'))
        )
      }
    },
    [resolveRows, t]
  )

  const exportCsv = useCallback(async () => {
    try {
      const rows = await resolveRows()
      if (rows.length === 0) return
      downloadCsv(scopeEntriesCsv(rows), 'scope-entries.csv')
    } catch (err) {
      toast.error(
        scopeErrorMessage(t, err, t('scope.entryBulk.readFailed', 'Could not read the entries.'))
      )
    }
  }, [resolveRows, t])

  const done = useCallback(() => {
    setPending(null)
    setSelection(null)
    setResetKey((n) => n + 1)
  }, [])

  const bulk = useMemo<DataTableBulk<ApiScopeTarget> | undefined>(() => {
    if (!canWrite && !canDelete) return undefined
    const more: ActionMenuEntry[] = []
    if (canWrite) {
      more.push(
        {
          id: 'exclude',
          icon: Ban,
          label: t('scope.entryBulk.act.exclude', 'Move out of scope'),
          onSelect: () => void open('exclude'),
        },
        {
          id: 'tier',
          icon: Gauge,
          label: t('scope.entryBulk.act.tier', 'Set highest intensity'),
          onSelect: () => void open('set_max_tier'),
        },
        {
          id: 'expiry',
          icon: CalendarClock,
          label: t('scope.entryBulk.act.expiry', 'Set end date'),
          onSelect: () => void open('set_expiry'),
        },
        {
          id: 'add-tags',
          icon: TagIcon,
          label: t('scope.entryBulk.act.addTags', 'Add tags'),
          onSelect: () => void open('add_tags'),
        },
        {
          id: 'remove-tags',
          icon: Tags,
          label: t('scope.entryBulk.act.removeTags', 'Remove tags'),
          onSelect: () => void open('remove_tags'),
        }
      )
    }
    more.push({
      id: 'export',
      icon: Download,
      section: 'export',
      label: t('scope.entryBulk.act.export', 'Export selected (CSV)'),
      onSelect: () => void exportCsv(),
    })
    if (canDelete) {
      more.push({
        id: 'delete',
        icon: Trash2,
        destructive: true,
        label: t('scope.entryBulk.act.delete', 'Delete'),
        onSelect: () => void open('delete'),
      })
    }
    return {
      rowLabel: (e) => e.pattern ?? '',
      noun: t('scope.entryBulk.noun', 'entries selected'),
      notSelectable: (e) =>
        ciTrustManaged(e)
          ? t('scope.entryBulk.ciManaged', 'A CI/CD connection keeps this entry: change it there.')
          : undefined,
      matching: { total, max: MAX_BULK_ENTRIES },
      onSelectionChange: setSelection,
      actions: canWrite ? (
        <>
          <Button variant="ghost" size="sm" onClick={() => void open('activate')}>
            <Power className="h-4 w-4" />
            {t('scope.entryBulk.act.activate', 'Activate')}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => void open('deactivate')}>
            <PowerOff className="h-4 w-4" />
            {t('scope.entryBulk.act.deactivate', 'Deactivate')}
          </Button>
        </>
      ) : null,
      more,
    }
  }, [canWrite, canDelete, t, total, open, exportCsv])

  const dialogs = (
    <ScopeBulkDialog
      pending={pending}
      needsApproval={needsApproval}
      onClose={() => setPending(null)}
      onDone={done}
    />
  )
  return { bulk, dialogs, resetKey }
}

/** Is this bulk change one that widens testing (re-authentication, approvals)? */
function widens(kind: ScopeBulkKind, tier: string, clearExpiry: boolean): boolean {
  return (
    kind === 'activate' ||
    (kind === 'set_max_tier' && tier !== 't0') ||
    (kind === 'set_expiry' && clearExpiry)
  )
}

interface ScopeBulkDialogProps {
  pending: Pending | null
  needsApproval: boolean
  onClose: () => void
  onDone: () => void
}

/**
 * The one confirm of every bulk change: what it does to scans, the value it
 * sets, and afterwards the entries that did not change and why.
 */
export function ScopeBulkDialog({ pending, needsApproval, onClose, onDone }: ScopeBulkDialogProps) {
  const { t } = useTranslation()
  const kind = pending?.kind
  const rows = useMemo(() => pending?.rows ?? [], [pending])
  const count = rows.length
  const [preview, setPreview] = useState<ApiBulkScopeTargetPreview | null>(null)
  const [previewFailed, setPreviewFailed] = useState(false)
  const [tier, setTier] = useState<'t0' | 't1' | 't2'>('t1')
  const [date, setDate] = useState('')
  const [noEnd, setNoEnd] = useState(false)
  const [tags, setTags] = useState('')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState<{ pattern: string; message: string }[] | null>(null)

  const previewAction = kind ? PREVIEW_OF[kind] : undefined
  useEffect(() => {
    setPreview(null)
    setPreviewFailed(false)
    setFailed(null)
    setTags('')
    setDate('')
    setNoEnd(false)
    setReason('')
    if (!previewAction || rows.length === 0) return
    let live = true
    previewBulkScopeTargets(previewAction, rows.map((e) => e.id ?? '').filter(Boolean))
      .then((p) => live && setPreview(p))
      .catch(() => live && setPreviewFailed(true))
    return () => {
      live = false
    }
  }, [previewAction, rows])

  if (!pending || !kind) return null

  const title = {
    activate: t(
      'scope.entryBulk.title.activate',
      'Activate {count, plural, one {# entry} other {# entries}}?',
      { count }
    ),
    deactivate: t(
      'scope.entryBulk.title.deactivate',
      'Deactivate {count, plural, one {# entry} other {# entries}}?',
      { count }
    ),
    exclude: t(
      'scope.entryBulk.title.exclude',
      'Move {count, plural, one {# entry} other {# entries}} out of scope?',
      { count }
    ),
    set_max_tier: t(
      'scope.entryBulk.title.tier',
      'Set the highest intensity of {count, plural, one {# entry} other {# entries}}',
      {
        count,
      }
    ),
    set_expiry: t(
      'scope.entryBulk.title.expiry',
      'Set the end date of {count, plural, one {# entry} other {# entries}}',
      { count }
    ),
    add_tags: t(
      'scope.entryBulk.title.addTags',
      'Add tags to {count, plural, one {# entry} other {# entries}}',
      { count }
    ),
    remove_tags: t(
      'scope.entryBulk.title.removeTags',
      'Remove tags from {count, plural, one {# entry} other {# entries}}',
      {
        count,
      }
    ),
    delete: t(
      'scope.entryBulk.title.delete',
      'Delete {count, plural, one {# entry} other {# entries}}?',
      { count }
    ),
  }[kind]

  const tagList = tags
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const invalid =
    (kind === 'set_expiry' && !noEnd && !date) ||
    ((kind === 'add_tags' || kind === 'remove_tags') && tagList.length === 0)
  const isWidening = widens(kind, tier, noEnd)
  const noEndLabel = t('scope.entryBulk.noEnd', 'No end date')
  const impact = previewAction ? impactText(t, preview, previewAction) : undefined
  const byId = new Map(rows.map((e) => [e.id ?? '', e.pattern ?? '']))

  const report = (results: ApiBulkScopeTargetActionResult[] | undefined, affected: number) => {
    const bad = (results ?? [])
      .filter((r) => !r.ok)
      .map((r) => ({
        pattern: byId.get(r.id ?? '') ?? r.id ?? '',
        message: scopeErrorText(t, r.code) ?? r.message ?? '',
      }))
    void invalidateScopeCache()
    if (bad.length === 0) {
      toast.success(
        t('scope.entryBulk.done', '{count, plural, one {# entry} other {# entries}} changed.', {
          count: affected,
        })
      )
      onDone()
      return
    }
    setFailed(bad)
  }

  const run = async () => {
    const ids = rows.map((e) => e.id ?? '').filter(Boolean)
    setBusy(true)
    try {
      if (kind === 'delete') {
        const n = await bulkDeleteScopeTargets(ids)
        void invalidateScopeCache()
        toast.success(
          t(
            'scope.entryBulk.deleted',
            '{count, plural, one {# entry} other {# entries}} deleted.',
            { count: n }
          )
        )
        onDone()
        return
      }
      if (kind === 'exclude') {
        // An exclusion per entry (what it names), then the entries leave effect.
        const items: ExclusionItem[] = []
        for (const e of rows) {
          const pattern = noLongerOursPattern(e)
          const type = exclusionTypeOf(e.target_type)
          if (pattern && type) items.push({ exclusion_type: type, pattern })
        }
        if (items.length > 0) {
          const added = await createExclusions(items, {
            kind: 'do_not_scan',
            reason: reason.trim() || undefined,
          })
          // The entries leave effect below either way; say when an exclusion does not hold yet.
          const notice = exclusionNotice(t, added)
          if (notice.tone !== 'success')
            toast[notice.tone](notice.message, { description: notice.description })
        }
        const res = await bulkScopeTargetAction({ action: 'deactivate', target_ids: ids })
        report(res?.results, res?.affected ?? 0)
        return
      }
      const input: BulkScopeTargetActionInput = { action: kind, target_ids: ids }
      if (kind === 'set_max_tier') input.max_tier = tier
      if (kind === 'set_expiry') {
        if (noEnd) input.clear_expiry = true
        else input.expires_at = new Date(`${date}T23:59:59`).toISOString()
      }
      if (kind === 'add_tags' || kind === 'remove_tags') input.tags = tagList
      const res = await bulkScopeTargetAction(input)
      report(res?.results, res?.affected ?? 0)
    } catch (err) {
      toast.error(
        scopeErrorMessage(t, err, t('scope.existing.failed', 'The change was not saved.'))
      )
    } finally {
      setBusy(false)
    }
  }

  const confirmLabel = {
    activate: t('scope.entryBulk.confirm.activate', 'Activate {count}', { count }),
    deactivate: t('scope.entryBulk.confirm.deactivate', 'Deactivate {count}', { count }),
    exclude: t('scope.entryBulk.confirm.exclude', 'Move {count} out', { count }),
    set_max_tier: t('scope.entryBulk.confirm.apply', 'Apply to {count}', { count }),
    set_expiry: t('scope.entryBulk.confirm.apply', 'Apply to {count}', { count }),
    add_tags: t('scope.entryBulk.confirm.apply', 'Apply to {count}', { count }),
    remove_tags: t('scope.entryBulk.confirm.apply', 'Apply to {count}', { count }),
    delete: t(
      'scope.entryBulk.confirm.delete',
      'Delete {count, plural, one {# entry} other {# entries}}',
      { count }
    ),
  }[kind]

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && (failed ? onDone() : onClose())}>
      <DialogContent size="md" data-testid="scope-bulk-dialog">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {!failed && previewAction && (
            <DialogDescription data-testid="scope-bulk-impact" aria-live="polite">
              {previewFailed
                ? t('scope.entryBulk.impact.failed', 'Could not count the assets.')
                : (impact ?? t('scope.entryBulk.impact.counting', 'Counting assets…'))}
            </DialogDescription>
          )}
        </DialogHeader>
        <DialogBody className="space-y-3 text-sm">
          {failed ? (
            <>
              <p data-testid="scope-bulk-failed-count">
                {t('scope.entryBulk.partial', '{changed} changed, {failed} not changed.', {
                  changed: count - failed.length,
                  failed: failed.length,
                })}
              </p>
              <ul className="max-h-60 divide-y overflow-y-auto rounded-md border">
                {failed.map((f, i) => (
                  <li key={`${i}:${f.pattern}`} className="space-y-0.5 px-3 py-2">
                    <span className="break-words font-mono text-xs">{f.pattern}</span>
                    <p className="text-xs text-muted-foreground break-words">{f.message}</p>
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <>
              {previewAction && (
                <p className="text-xs text-muted-foreground">
                  {t('scope.entryBulk.visibleOnly', 'Counts the assets you can see.')}
                </p>
              )}
              {kind === 'set_max_tier' && (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="scope-bulk-tier">
                    {t('scope.entryBulk.tier', 'Highest intensity')}
                  </Label>
                  <Select value={tier} onValueChange={(v) => setTier(v as 't0' | 't1' | 't2')}>
                    <SelectTrigger id="scope-bulk-tier" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {(['t0', 't1', 't2'] as const).map((v) => (
                        <SelectItem key={v} value={v}>
                          {t(`scope.tier.label.${v}`, TIER_LABEL[v] ?? v)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              {kind === 'set_expiry' && (
                <div className="flex flex-col gap-2">
                  <Label htmlFor="scope-bulk-date">
                    {t('scope.entryBulk.endDate', 'End date')}
                  </Label>
                  <Input
                    id="scope-bulk-date"
                    type="date"
                    value={date}
                    disabled={noEnd}
                    min={new Date().toISOString().slice(0, 10)}
                    onChange={(e) => setDate(e.target.value)}
                  />
                  <label className="flex items-center gap-2">
                    <Checkbox checked={noEnd} onCheckedChange={(v) => setNoEnd(!!v)} />
                    {noEndLabel}
                  </label>
                </div>
              )}
              {(kind === 'add_tags' || kind === 'remove_tags') && (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="scope-bulk-tags">{t('scope.entryBulk.tags', 'Tags')}</Label>
                  <Input
                    id="scope-bulk-tags"
                    value={tags}
                    placeholder={t('scope.entryBulk.tagsHint', 'web, production')}
                    onChange={(e) => setTags(e.target.value)}
                  />
                </div>
              )}
              {kind === 'exclude' && (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="scope-bulk-reason">{t('scope.entryBulk.reason', 'Reason')}</Label>
                  <Input
                    id="scope-bulk-reason"
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                  <p className="text-xs text-muted-foreground">
                    {t(
                      'scope.entryBulk.excludeHint',
                      'Adds an exclusion for what each entry names, then deactivates the entries.'
                    )}
                  </p>
                </div>
              )}
              {kind === 'delete' && (
                <p className="text-muted-foreground">
                  {t(
                    'scope.entryBulk.deleteHint',
                    'Assets and their findings stay. Adding an entry back may need approval.'
                  )}
                </p>
              )}
              {isWidening && (
                <p className="text-muted-foreground" data-testid="scope-bulk-widening">
                  {needsApproval
                    ? t(
                        'scope.entryBulk.wideningApproval',
                        'This widens testing: you confirm it is you once, and entries wait for approval.'
                      )
                    : t(
                        'scope.entryBulk.widening',
                        'This widens testing: you confirm it is you once.'
                      )}
                </p>
              )}
            </>
          )}
        </DialogBody>
        <DialogFooter>
          {failed ? (
            <Button onClick={onDone}>{t('common.close', 'Close')}</Button>
          ) : (
            <>
              <Button variant="outline" onClick={onClose} disabled={busy}>
                {t('common.cancel', 'Cancel')}
              </Button>
              <Button
                variant={kind === 'delete' ? 'destructive' : 'default'}
                onClick={() => void run()}
                disabled={busy || invalid}
                data-testid="scope-bulk-confirm"
              >
                {confirmLabel}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/**
 * The exclusion type for what an entry of this type names; undefined for a
 * kind an exclusion does not name (the entry is still deactivated).
 */
function exclusionTypeOf(
  targetType: string | undefined
): ExclusionItem['exclusion_type'] | undefined {
  switch (targetType) {
    case 'domain':
    case 'subdomain':
    case 'wildcard':
      return 'domain'
    case 'ip_address':
    case 'cidr':
    case 'ip_range':
      return targetType
    default:
      return undefined
  }
}
