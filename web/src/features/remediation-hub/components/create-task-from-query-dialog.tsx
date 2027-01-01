'use client'

/**
 * Creates a remediation task from a query (server/docs/rfcs/RFC-098-remediation-tasks.md,
 * "Tasks from a query"). The person writes or opens a "findings where ..."
 * query, previews what it selects in their own access (count, breakdowns,
 * a sample, matches other tasks hold, the earliest SLA deadline and a
 * suggested owner), then creates the task as a snapshot or with auto include.
 * Findings another active task holds are skipped unless the person moves
 * them, with a reason, out of a task they may change.
 */

import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import { toast } from 'sonner'
import { Loader2 } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import { Button } from '@/components/ui/button'
import { DisabledReason } from '@/components/ui/disabled-reason'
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
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import type { ConflictResolution } from '../api/types'
import { useRevalidateHub } from '../api/use-remediation-hub'
import { useOwnerNames } from '../api/use-owner-names'
import { usePickerOwners } from '../api/use-picker-owners'
import {
  MAX_QUERY_TASK_FINDINGS,
  taskQueryApi,
  type QueryMode,
  type QueryTaskPreview,
} from '../api/use-task-query'
import { claimConflicts } from '../lib/claim-conflicts'
import { ClaimConflictStep } from './claim-conflict-step'
import { ConfirmNewOption, confirmNewText } from './confirm-new'
import { OwnerCombobox, gapOf } from './owner-combobox'
import { Skeleton } from '@/components/ui/skeleton'
import { useMyUserId } from '@/hooks/use-my-user-id'
import { queryApi, useQuerySchema, type ParseResult } from '@/features/query/api/query-api'
import { useFilterLabels } from '@/features/findings/filters/use-filter-labels'
import { describedWithLabels, taskTitleFromQuery } from '../lib/task-title'
import { readBareCondition } from '@/features/query/lib/bare-condition'
import { QueryPreviewPanel } from './query-preview-panel'
import { apiMessage } from './suggestions-inbox'
import { loadPart } from '@/lib/deployment-skew'

// The query editor (completion, field descriptions) loads when the dialog
// opens, not with the pages that offer the dialog.
const QueryInput = lazy(() =>
  loadPart(() =>
    import('@/features/query/components/query-input').then((m) => ({ default: m.QueryInput }))
  )
)

const NONE = '__none__'

/** The text a task stores: the long form the server printed for a short one. */
function taskTextOf(parsed: ParseResult, typed: string): string {
  return parsed.valid && parsed.form === 'short' && parsed.query ? parsed.query : typed
}

/** An example of the language, shown while the box is empty (never a value). */
const QUERY_EXAMPLE = 'findings where severity in (critical, high)'
/** Picked names listed before "and N more". */
const SELECTION_LISTED = 5

export function CreateTaskFromQueryDialog({
  open,
  onOpenChange,
  initialQuery,
  initialTitle,
  ignoredFilters,
  selectionNames,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** A query to start from (the findings list's filters, as text). */
  initialQuery?: string
  /** A title to start from (the page that opened the dialog names the work). */
  initialTitle?: string
  /** List params that could not be carried into the query. */
  ignoredFilters?: string[]
  /**
   * What the person picked (CVE ids of selected rows): named in words at the
   * top, with the query it became folded away as the advanced form (UX-129).
   */
  selectionNames?: string[]
}) {
  const { t, locale } = useTranslation()
  // The words of the suggested title: the filter chips' own, and the field
  // names the query schema knows (the editor loads the same schema).
  const filterLabels = useFilterLabels()
  const { data: schema } = useQuerySchema('findings', open)
  const fieldPaths = useMemo(() => (schema?.fields ?? []).map((f) => f.path), [schema])
  const router = useRouter()
  const owners = useOwnerNames()
  const me = useMyUserId()
  const revalidate = useRevalidateHub()
  const [query, setQuery] = useState('')
  const picked = selectionNames ?? []
  const [showQuery, setShowQuery] = useState(false)
  // The box takes the short form too; tasks store the long form the
  // server printed for it.
  const [parsed, setParsed] = useState<ParseResult | null>(null)
  const taskText = parsed ? taskTextOf(parsed, query) : query
  // The server's refusal of the text Preview checked, shown under the box
  // until the text changes.
  const [checked, setChecked] = useState<ParseResult | null>(null)
  const [preview, setPreview] = useState<QueryTaskPreview | null>(null)
  const [previewedText, setPreviewedText] = useState('')
  const [title, setTitle] = useState('')
  // The title is the dialog's suggestion until the person types one (or the
  // page that opened the dialog gave one): a suggestion follows each preview.
  const [titleIsTheirs, setTitleIsTheirs] = useState(false)
  const [user, setUser] = useState(NONE)
  const [group, setGroup] = useState(NONE)
  const [deadline, setDeadline] = useState('')
  const [confirmNew, setConfirmNew] = useState(false)
  const [consent, setConsent] = useState(false)
  const [mode, setMode] = useState<QueryMode>('snapshot')
  const [cap, setCap] = useState(String(MAX_QUERY_TASK_FINDINGS))
  const [move, setMove] = useState<Set<string>>(new Set())
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState<'preview' | 'create' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const sampleIds = useMemo(() => preview?.stats?.sample.map((x) => x.finding_id), [preview])
  const picker = usePickerOwners({ findingIds: sampleIds }, open)
  const { hasPermission } = usePermissions()
  const canAssign = hasPermission(Permission.FindingsAssign)

  useEffect(() => {
    if (!open) return
    // No filter to start from: an empty box with an example as its
    // placeholder. A real value there looked typed, and typing after it
    // made a text the language cannot read.
    setQuery(initialQuery?.trim() ?? '')
    setParsed(null)
    setChecked(null)
    setPreview(null)
    setPreviewedText('')
    setTitle(initialTitle?.trim() ?? '')
    setTitleIsTheirs(!!initialTitle?.trim())
    setUser(NONE)
    setGroup(NONE)
    setDeadline('')
    setConfirmNew(false)
    setConsent(false)
    setMode('snapshot')
    setCap(String(MAX_QUERY_TASK_FINDINGS))
    setMove(new Set())
    setReason('')
    setError(null)
    // Reset only when the dialog opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  // Nothing reaches the server while the person types: Preview (or
  // Ctrl/Cmd+Enter in the box) checks the text once, then previews it.
  const runPreview = useCallback(
    async (checkedText?: ParseResult) => {
      setBusy('preview')
      setError(null)
      try {
        // A long-form condition typed without "findings where" is read as
        // that condition, not as a search for its words.
        const res = await readBareCondition(
          'findings',
          query,
          checkedText ?? (await queryApi.parse({ entity: 'findings', text: query }))
        )
        if (!res.valid) {
          setChecked(res)
          setPreview(null)
          return
        }
        setParsed(res)
        const p = await taskQueryApi.preview(taskTextOf(res, query))
        setPreview(p)
        setPreviewedText(query)
        setMove(new Set())
        setReason('')
        // A name that says what the task fixes, from the query in words, so
        // two query tasks are not both "Fix findings matching a query". It
        // follows the latest preview until the person writes their own.
        if (!titleIsTheirs || !title.trim()) {
          // The conditions in the reader's language, in the filter chips'
          // words (never a field's internal name). A query with no such
          // sentence (an OR, a group) falls back to the server's English
          // description for an English reader, with field names as labels,
          // and to the plain default title in any other language.
          // The description reads like the Explain panel ("Count of findings
          // where ..."); a task fixes the findings, it does not count them.
          const words = p.description?.trim().replace(/^count of\s+/i, '')
          setTitle(
            taskTitleFromQuery(res, t, locale, filterLabels) ??
              (words && locale.startsWith('en')
                ? t('remediationQuery.create.titleFrom', undefined, {
                    query: describedWithLabels(words, fieldPaths, t),
                  }).slice(0, 300)
                : t('remediationQuery.create.defaultTitle'))
          )
        }
        // The owner: the common owner of the findings when there is one,
        // else the person creating the task (they can pick another).
        const s = p.suggested_assignee
        if (s?.user_id && user === NONE) setUser(s.user_id)
        else if (s?.group_id && group === NONE) setGroup(s.group_id)
        else if (user === NONE && group === NONE && me && owners.users.some((u) => u.id === me))
          setUser(me)
      } catch (err) {
        setPreview(null)
        setError(apiMessage(err, t('remediationQuery.create.previewFailed')))
      } finally {
        setBusy(null)
      }
    },
    [
      fieldPaths,
      filterLabels,
      group,
      locale,
      me,
      owners.users,
      query,
      t,
      title,
      titleIsTheirs,
      user,
    ]
  )

  const chosen = {
    userId: user === NONE ? undefined : user,
    groupId: group === NONE ? undefined : group,
  }
  // Only the candidate picker can say what the person picked cannot see.
  const gap = picker.fromCandidates ? gapOf(picker.access, chosen) : undefined
  const needsConsent = !!gap && (!canAssign || !consent)
  const shareAccess = !!gap && consent
  const stale = preview !== null && previewedText !== query
  const capN = Number(cap)
  const capValid =
    mode === 'snapshot' || (Number.isInteger(capN) && capN >= 1 && capN <= MAX_QUERY_TASK_FINDINGS)
  const moveNeedsReason = move.size > 0 && reason.trim().length === 0
  const canCreate =
    preview !== null &&
    !stale &&
    !preview.too_many &&
    preview.total > 0 &&
    (preview.claimable > 0 || move.size > 0) &&
    title.trim().length > 0 &&
    capValid &&
    !moveNeedsReason &&
    !needsConsent
  // The preview panel already explains "too many" and "no match" itself.
  // Before the first preview the reason is said too: a greyed Create with no
  // word was the complaint (UX-129). An out-of-date preview says so beside
  // the Preview button already.
  const blockerOnPage =
    !canCreate && (preview === null || (!stale && !preview.too_many && preview.total > 0))
  // Why Create is off, in the order a person fixes it.
  const createBlocker = canCreate
    ? undefined
    : preview === null
      ? t('remediationQuery.create.blocked.noPreview')
      : stale
        ? t('remediationQuery.create.stale')
        : preview.too_many
          ? t('remediationQuery.create.blocked.tooMany', undefined, { max: preview.max })
          : preview.total === 0
            ? t('remediationQuery.create.blocked.noMatch')
            : preview.claimable === 0 && move.size === 0
              ? t('remediationQuery.create.blocked.noneCanJoin')
              : title.trim().length === 0
                ? t('remediationQuery.create.blocked.noTitle')
                : moveNeedsReason
                  ? t('remediationQuery.create.blocked.moveReason')
                  : !capValid
                    ? t('remediationQuery.create.blocked.cap', undefined, {
                        max: MAX_QUERY_TASK_FINDINGS,
                      })
                    : undefined

  const given = user !== NONE || group !== NONE
  const confirming = given && confirmNew

  const create = useCallback(async () => {
    if (!preview) return
    setBusy('create')
    setError(null)
    let conflicts: ConflictResolution | undefined
    if (preview.conflicts.length > 0) {
      conflicts = move.size > 0 ? { move: [...move], move_reason: reason.trim() } : { skip: true }
    }
    try {
      const res = await taskQueryApi.create({
        title: title.trim(),
        query: taskText,
        mode,
        ...(mode === 'auto' ? { cap: capN } : {}),
        ...(user !== NONE ? { assignee_user_id: user } : {}),
        ...(group !== NONE ? { assignee_group_id: group } : {}),
        ...(deadline ? { deadline } : {}),
        ...(shareAccess ? { confirm_owner_access: true } : {}),
        ...(conflicts ? { conflicts } : {}),
        ...(confirming ? { confirm_new: true } : {}),
      })
      void revalidate()
      toast.success(
        t('remediationQuery.create.created', undefined, {
          task: res.task.title,
          count: res.added + res.moved,
        }),
        {
          description: confirmNewText([res], t) || undefined,
          action: {
            label: t('remediationQuery.create.open'),
            onClick: () => router.push(`/remediation/tasks/${res.task.id}`),
          },
        }
      )
      onOpenChange(false)
      router.push(`/remediation/tasks/${res.task.id}`)
    } catch (err) {
      const found = claimConflicts(err)
      if (found && found.length > 0) {
        // Someone claimed a match since the preview: show the conflicts as
        // they are now and let the person decide again.
        setPreview({
          ...preview,
          conflicts: found,
          claimable: Math.max(0, preview.total - found.length),
        })
        setMove(new Set())
        setError(t('remediationQuery.create.conflictsChanged'))
      } else {
        setError(apiMessage(err, t('remediationQuery.create.failed')))
      }
    } finally {
      setBusy(null)
    }
  }, [
    capN,
    confirming,
    shareAccess,
    deadline,
    group,
    mode,
    move,
    onOpenChange,
    preview,
    reason,
    revalidate,
    router,
    t,
    taskText,
    title,
    user,
  ])

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>{t('remediationQuery.create.title')}</DialogTitle>
          <DialogDescription>{t('remediationQuery.create.description')}</DialogDescription>
        </DialogHeader>
        <DialogBody className="space-y-5">
          {picked.length > 0 && (
            <p className="text-sm" data-testid="query-task-selection">
              {t('remediationQuery.create.selection', undefined, {
                count: picked.length,
                names:
                  picked.slice(0, SELECTION_LISTED).join(', ') +
                  (picked.length > SELECTION_LISTED
                    ? t('remediationQuery.create.selectionMore', undefined, {
                        count: picked.length - SELECTION_LISTED,
                      })
                    : ''),
              })}
            </p>
          )}
          <div className="space-y-1.5" hidden={picked.length > 0 && !showQuery}>
            <Label htmlFor="task-query">{t('remediationQuery.create.queryLabel')}</Label>
            <Suspense fallback={<Skeleton className="h-20 w-full" />}>
              <QueryInput
                entity="findings"
                id="task-query"
                value={query}
                onChange={(text) => {
                  setQuery(text)
                  setChecked(null)
                }}
                onSubmit={(res) => void runPreview(res)}
                checked={checked}
                placeholder={t('remediationQuery.create.queryPlaceholder', undefined, {
                  example: QUERY_EXAMPLE,
                })}
                multiline
              />
            </Suspense>
            {ignoredFilters && ignoredFilters.length > 0 && (
              <p className="text-xs text-warning">
                {t('remediationQuery.create.ignoredFilters', undefined, {
                  filters: ignoredFilters.join(', '),
                })}
              </p>
            )}
          </div>
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => void runPreview()}
                disabled={busy !== null || query.trim().length === 0}
              >
                {busy === 'preview' && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
                {preview
                  ? t('remediationQuery.create.previewAgain')
                  : t('remediationQuery.create.preview')}
              </Button>
              {stale && (
                <span className="text-muted-foreground text-xs">
                  {t('remediationQuery.create.stale')}
                </span>
              )}
              {picked.length > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  aria-expanded={showQuery}
                  aria-controls="task-query"
                  onClick={() => setShowQuery((v) => !v)}
                >
                  {showQuery
                    ? t('remediationQuery.create.hideQuery')
                    : t('remediationQuery.create.showQuery')}
                </Button>
              )}
            </div>
          </div>

          {preview && <QueryPreviewPanel preview={preview} ownerName={owners} />}

          {preview && !preview.too_many && preview.conflicts.length > 0 && (
            <ClaimConflictStep
              conflicts={preview.conflicts}
              selected={move}
              onToggle={(id, on) =>
                setMove((s) => {
                  const next = new Set(s)
                  if (on) next.add(id)
                  else next.delete(id)
                  return next
                })
              }
              reason={reason}
              onReason={setReason}
            />
          )}

          {preview && !preview.too_many && preview.total > 0 && (
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="query-task-title">{t('remediationQuery.create.taskTitle')}</Label>
                <Input
                  id="query-task-title"
                  value={title}
                  maxLength={300}
                  onChange={(e) => {
                    setTitle(e.target.value)
                    setTitleIsTheirs(e.target.value.trim().length > 0)
                  }}
                />
              </div>
              <div className="grid gap-4 sm:grid-cols-3">
                {picker.fromCandidates ? (
                  <div className="space-y-1.5 sm:col-span-2">
                    <Label htmlFor="query-task-user">{t('remediationQuery.create.owner')}</Label>
                    <OwnerCombobox
                      id="query-task-user"
                      label={t('remediationQuery.create.owner')}
                      value={chosen}
                      onChange={(v) => {
                        setUser(v.userId ?? NONE)
                        setGroup(v.groupId ?? NONE)
                      }}
                      users={picker.users}
                      groups={picker.groups}
                      usersState={picker.usersState}
                      groupsState={picker.groupsState}
                      access={picker.access}
                      search={picker.search}
                      canAssign={canAssign}
                      consent={consent}
                      onConsentChange={setConsent}
                    />
                  </div>
                ) : (
                  <>
                    <div className="space-y-1.5">
                      <Label htmlFor="query-task-user">{t('remediationQuery.create.owner')}</Label>
                      <Select value={user} onValueChange={setUser}>
                        <SelectTrigger id="query-task-user">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={NONE}>
                            {t('remediationQuery.create.noOwner')}
                          </SelectItem>
                          {owners.users.map((u) => (
                            <SelectItem key={u.id} value={u.id}>
                              {u.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-1.5">
                      <Label htmlFor="query-task-group">{t('remediationQuery.create.team')}</Label>
                      <Select value={group} onValueChange={setGroup}>
                        <SelectTrigger id="query-task-group">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={NONE}>
                            {t('remediationQuery.create.noTeam')}
                          </SelectItem>
                          {owners.groups.map((g) => (
                            <SelectItem key={g.id} value={g.id}>
                              {g.name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </div>
                  </>
                )}
                <div className="space-y-1.5">
                  <Label htmlFor="query-task-deadline">
                    {t('remediationQuery.create.deadline')}
                  </Label>
                  <Input
                    id="query-task-deadline"
                    type="date"
                    value={deadline}
                    onChange={(e) => setDeadline(e.target.value)}
                  />
                </div>
              </div>
              {given && (
                <ConfirmNewOption
                  id="query-task-confirm-new"
                  checked={confirmNew}
                  onCheckedChange={setConfirmNew}
                  t={t}
                />
              )}
              <fieldset className="space-y-2">
                <legend className="text-sm font-medium">{t('remediationQuery.mode.label')}</legend>
                <RadioGroup
                  value={mode}
                  onValueChange={(v) => setMode(v as QueryMode)}
                  className="gap-3"
                >
                  <label className="flex items-start gap-3 rounded-md border p-3 text-sm">
                    <RadioGroupItem value="snapshot" id="query-mode-snapshot" className="mt-0.5" />
                    <span>
                      <span className="font-medium">{t('remediationQuery.mode.snapshot')}</span>
                      <span className="text-muted-foreground block text-xs">
                        {t('remediationQuery.mode.snapshotHelp')}
                      </span>
                    </span>
                  </label>
                  <label className="flex items-start gap-3 rounded-md border p-3 text-sm">
                    <RadioGroupItem value="auto" id="query-mode-auto" className="mt-0.5" />
                    <span>
                      <span className="font-medium">{t('remediationQuery.mode.auto')}</span>
                      <span className="text-muted-foreground block text-xs">
                        {t('remediationQuery.mode.autoHelp')}
                      </span>
                    </span>
                  </label>
                </RadioGroup>
                {mode === 'auto' && (
                  <div className="space-y-2 rounded-md bg-muted/50 p-3 text-xs">
                    <ul className="list-disc space-y-1 pl-4">
                      <li>{t('remediationQuery.mode.guardUnclaimed')}</li>
                      <li>{t('remediationQuery.mode.guardScope')}</li>
                      <li>{t('remediationQuery.mode.guardSuspend')}</li>
                      <li>{t('remediationQuery.mode.guardNotify')}</li>
                    </ul>
                    <div className="flex items-center gap-2 pt-1">
                      <Label htmlFor="query-task-cap" className="text-xs">
                        {t('remediationQuery.mode.cap')}
                      </Label>
                      <Input
                        id="query-task-cap"
                        type="number"
                        min={1}
                        max={MAX_QUERY_TASK_FINDINGS}
                        value={cap}
                        className="w-28"
                        aria-invalid={!capValid}
                        onChange={(e) => setCap(e.target.value)}
                      />
                    </div>
                  </div>
                )}
              </fieldset>
            </div>
          )}

          {error && (
            <p role="alert" className="text-destructive text-sm">
              {error}
            </p>
          )}
          {/* What is still missing before Create works, once a preview
              exists: in words on the page, not only on hover. */}
          {blockerOnPage && createBlocker && (
            <p id="query-task-blocker" className="text-muted-foreground text-sm">
              {createBlocker}
            </p>
          )}
        </DialogBody>
        <DialogFooter>
          <Button
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={busy === 'create'}
          >
            {t('remediationQuery.create.cancel')}
          </Button>
          <DisabledReason reason={createBlocker}>
            <Button
              onClick={create}
              disabled={!canCreate || busy !== null}
              aria-describedby={blockerOnPage ? 'query-task-blocker' : undefined}
            >
              {busy === 'create' && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
              {t('remediationQuery.create.submit')}
            </Button>
          </DisabledReason>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
