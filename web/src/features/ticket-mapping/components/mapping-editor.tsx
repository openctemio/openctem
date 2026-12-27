'use client'

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { toast } from 'sonner'
import { useRouter } from 'next/navigation'
import {
  ArrowLeft,
  Download,
  FlaskConical,
  Link2,
  MoreHorizontal,
  RefreshCw,
  ShieldCheck,
  Trash2,
  TriangleAlert,
  Upload,
  Send,
} from 'lucide-react'
import { Main, useBreadcrumbTitle } from '@/components/layout'
import Link from '@/components/link'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ErrorState, FilePicker, PageHeader, PageStack, SettingsSaveBar } from '@/features/shared'
import { confirmName } from '@/lib/confirm-name'
import { usePermissions, Permission } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { exportToJSON } from '@/lib/utils'
import { cn } from '@/lib/utils'
import {
  invalidateMappings,
  mappingApi,
  useMappingCatalog,
  useMappingProfile,
  useProjectMeta,
} from '../api/use-ticket-mapping-api'
import {
  MAP_FIELD_CODES,
  REMOVE_ROW_CODES,
  clearFitNotes,
  exportDocument,
  fitNotesFor,
  normalizeSpec,
  withoutIssueRow,
} from '../lib/mapping-utils'
import { issueText } from '../lib/issue-text'
import type {
  CatalogAttribute,
  FieldState,
  MappingSpec,
  Minimization,
  ValidationIssue,
} from '../types/ticket-mapping.types'
import { FieldMapper, MappingSettingsBar } from './field-mapper'
import { NeedsYouChecklist } from './needs-you-checklist'
import { mappingStatusText } from '../lib/mapping-status'
import { TicketsDoNotFollowNote } from '@/features/integrations/components/ticket-changes-dialog'
import { WorkflowMapper } from './workflow-mapper'
import { MappingPreview } from './mapping-preview'
import { MappingHistory } from './mapping-history'

interface IssueListProps {
  /** Whether the check behind `issues` answered; omitted = it did. */
  check?: CheckState
  onCheckAgain?: () => void
  issues: ValidationIssue[]
  /** One-click fix of a row whose field is not on the create screen. */
  onRemoveRow?: (issue: ValidationIssue) => void
  /** One-click start on a required field without a mapping. */
  onMapField?: (issue: ValidationIssue) => void
  /** Fixes of a required field the data level leaves empty. */
  onFixBlocked?: (issue: ValidationIssue, how: 'template' | 'raise' | 'other') => void
  /** Whether a summary-level source is suggested for the field. */
  canUseTemplate?: (issue: ValidationIssue) => boolean
}

const LEVELS: Minimization[] = ['title_only', 'summary', 'full']

/** Issues the needs-you checklist shows; the problem list leaves them out. */
const CHECKLIST_CODES = ['required_unmapped', 'required_minimized']

/** The attributes a higher data level would add, for the confirm. */
export function addedByLevel(
  attrs: CatalogAttribute[],
  from: Minimization,
  to: Minimization
): string[] {
  const a = LEVELS.indexOf(from)
  const b = LEVELS.indexOf(to)
  return attrs
    .filter((x) => {
      const r = LEVELS.indexOf(x.tier)
      return r > a && r <= b
    })
    .map((x) => x.path)
}

/** What the problems list may claim: nothing before a check answered. */
export type CheckState = 'checking' | 'done' | 'failed'

export function IssueList({ issues, check = 'done', onCheckAgain, ...fixes }: IssueListProps) {
  const { onRemoveRow, onMapField, onFixBlocked, canUseTemplate } = fixes
  const { t, locale } = useTranslation()
  if (check === 'failed') {
    return (
      <div className="grid gap-2">
        <div className="flex flex-wrap items-center gap-2 text-sm text-warning" role="alert">
          <TriangleAlert className="h-4 w-4" aria-hidden />
          <span>
            {issues.length > 0
              ? t(
                  'ticketMapping.editor.checkFailedEarlier',
                  'Could not check against the Jira project. The problems below are from before.'
                )
              : t(
                  'ticketMapping.editor.checkFailed',
                  'Could not check against the Jira project. There may be problems not shown here.'
                )}
          </span>
          {onCheckAgain && (
            <Button variant="outline" size="sm" onClick={onCheckAgain}>
              {t('ticketMapping.editor.checkAgain', 'Check again')}
            </Button>
          )}
        </div>
        {issues.length > 0 && <IssueList issues={issues} {...fixes} />}
      </div>
    )
  }
  if (issues.length === 0 && check === 'checking') {
    return (
      <p className="text-sm text-muted-foreground" role="status">
        {t('ticketMapping.editor.checkingJira', 'Checking against the Jira project…')}
      </p>
    )
  }
  if (issues.length === 0) {
    return (
      <p className="flex items-center gap-2 text-sm text-success" role="status">
        <ShieldCheck className="h-4 w-4" aria-hidden />
        {t('ticketMapping.editor.noIssues', 'No problems found against the Jira project.')}
      </p>
    )
  }
  return (
    <ul className="grid gap-1 text-sm" aria-label={t('ticketMapping.editor.issues', 'Problems')}>
      {issues.map((i, idx) => (
        <li
          key={idx}
          className={cn(
            'rounded px-2 py-1',
            i.severity === 'error'
              ? 'bg-destructive/10 text-destructive'
              : i.severity === 'warning'
                ? 'bg-warning/10 text-warning'
                : 'bg-muted text-muted-foreground'
          )}
        >
          <span className="me-2 font-medium">
            {t(`ticketMapping.severity.${i.severity}`, i.severity)}
          </span>
          {issueText(t, locale, i)}
          {onRemoveRow &&
            (REMOVE_ROW_CODES as readonly string[]).includes(i.code) &&
            (i.row_id || i.field_id) && (
              <Button variant="outline" size="sm" className="ms-2" onClick={() => onRemoveRow(i)}>
                <Trash2 className="me-1 h-3 w-3" aria-hidden />
                {t('ticketMapping.fix.removeRow', 'Remove this row')}
              </Button>
            )}
          {onFixBlocked && i.code === 'required_minimized' && i.field_id && (
            <span className="ms-2 inline-flex flex-wrap gap-1">
              {canUseTemplate?.(i) && (
                <Button variant="outline" size="sm" onClick={() => onFixBlocked(i, 'template')}>
                  {t('ticketMapping.fix.useTemplate', 'Use the description template')}
                </Button>
              )}
              <Button variant="outline" size="sm" onClick={() => onFixBlocked(i, 'raise')}>
                {t('ticketMapping.fix.raiseLevel', 'Send more data')}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => onFixBlocked(i, 'other')}>
                {t('ticketMapping.fix.otherSource', 'Pick another source')}
              </Button>
            </span>
          )}
          {onMapField && (MAP_FIELD_CODES as readonly string[]).includes(i.code) && i.field_id && (
            <Button variant="outline" size="sm" className="ms-2" onClick={() => onMapField(i)}>
              <Link2 className="me-1 h-3 w-3" aria-hidden />
              {t('ticketMapping.fix.mapField', 'Map this field')}
            </Button>
          )}
        </li>
      ))}
    </ul>
  )
}

/** The mapping editor of one profile: fields, status, preview, history. Edits
 *  go to the draft; publishing checks the draft against the live Jira project. */
export function MappingEditor({ id }: { id: string }) {
  const { t } = useTranslation()
  const router = useRouter()
  const { can } = usePermissions()
  const canManage = can(Permission.IntegrationsManage)
  const { data: view, error, isLoading, mutate } = useMappingProfile(id)
  const profile = view?.profile
  useBreadcrumbTitle(profile?.name)
  const { data: catalog } = useMappingCatalog(profile?.object_kind)
  const {
    data: meta,
    isLoading: metaLoading,
    mutate: reloadMeta,
  } = useProjectMeta(
    profile?.integration_id,
    profile?.project_key,
    profile?.issue_type_id,
    profile?.project_id
  )

  const base = view?.draft ?? view?.published
  const [spec, setSpec] = useState<MappingSpec | null>(null)
  const [dirty, setDirty] = useState(false)
  const [issues, setIssues] = useState<ValidationIssue[]>([])
  // Field states come with the issues from one check of the spec on screen.
  const [fieldStates, setFieldStates] = useState<FieldState[]>([])
  const [checking, setChecking] = useState(false)
  // Only a check that answered may say "no problems": a failed one says so.
  const [checkState, setCheckState] = useState<CheckState>('checking')
  // A raised data level waits for the admin to confirm what more is sent.
  const [raiseTo, setRaiseTo] = useState<Minimization | null>(null)
  const [busy, setBusy] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [importText, setImportText] = useState('')
  const [importFile, setImportFile] = useState<File | null>(null)
  // Import was pressed with nothing to import: said under the document.
  const [importTried, setImportTried] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [askDryRunOff, setAskDryRunOff] = useState(false)
  const [tab, setTab] = useState('fields')
  // Rows a preset or a reload left out (their field is not on the create screen).
  const [fitNotes, setFitNotes] = useState<ValidationIssue[]>(() => fitNotesFor(id))
  // A required field the admin chose to map: the field mapper asks for its source.
  const [targetField, setTargetField] = useState<string | null>(null)
  const [focusRow, setFocusRow] = useState<string | null>(null)

  const setDryRun = async (value: boolean) => {
    try {
      await mappingApi.setDryRun(id, value)
      await mutate()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.dryRunFailed', 'Could not change dry run'))
      )
    }
  }

  useEffect(() => {
    if (base && !dirty) setSpec(normalizeSpec(base.spec))
  }, [base, dirty])

  // The check runs on the spec on screen (saved or not) after every change,
  // a reload or a suggestion, so the problems are never older than the
  // field list. Only the latest answer is kept.
  const checkSeq = useRef(0)
  const verify = useCallback(
    async (s?: MappingSpec | null) => {
      const seq = ++checkSeq.current
      setChecking(true)
      try {
        const res = await mappingApi.verify(id, 0, s ?? undefined)
        if (seq !== checkSeq.current) return
        setIssues(res.issues ?? [])
        setFieldStates(res.field_states ?? [])
        setCheckState('done')
      } catch {
        // The editor still works without the check: say that it failed, and
        // keep what an earlier check found on screen.
        if (seq === checkSeq.current) setCheckState('failed')
      } finally {
        if (seq === checkSeq.current) setChecking(false)
      }
    },
    [id]
  )
  useEffect(() => {
    if (!profile || !spec) return
    const timer = setTimeout(() => void verify(spec), 400)
    return () => clearTimeout(timer)
  }, [profile, spec, verify])

  const edit = (s: MappingSpec) => {
    setSpec(s)
    setDirty(true)
  }

  const save = async (): Promise<number | null> => {
    if (!spec || !profile) return null
    setBusy(true)
    try {
      const res = await mappingApi.saveDraft(id, spec, profile.draft_version)
      setIssues(res.issues)
      setDirty(false)
      clearFitNotes(id)
      await mutate()
      toast.success(t('ticketMapping.editor.saved', 'Draft v{v} saved', { v: res.version.version }))
      return res.version.version
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.saveFailed', 'Could not save the draft'))
      )
      return null
    } finally {
      setBusy(false)
    }
  }

  const publish = async () => {
    if (!profile) return
    let draft = profile.draft_version
    if (dirty || draft === 0) {
      const v = await save()
      if (!v) return
      draft = v
    }
    setBusy(true)
    try {
      const res = await mappingApi.publish(id, draft)
      setIssues(res.issues)
      await invalidateMappings(id)
      toast.success(
        t('ticketMapping.editor.published', 'Version {v} published', { v: res.version.version })
      )
    } catch (err) {
      const details = (err as { details?: { issues?: ValidationIssue[] } })?.details
      if (details?.issues) setIssues(details.issues)
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.publishFailed', 'Could not publish'))
      )
    } finally {
      setBusy(false)
    }
  }

  const discard = async () => {
    setBusy(true)
    try {
      await mappingApi.discardDraft(id)
      setDirty(false)
      await mutate()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.discardFailed', 'Could not discard the draft'))
      )
    } finally {
      setBusy(false)
    }
  }

  const checkDrift = async () => {
    try {
      const res = await mappingApi.drift(id)
      setIssues(res.issues)
      await mutate()
      toast[res.drifted ? 'warning' : 'success'](
        res.drifted
          ? t('ticketMapping.editor.drifted', 'Jira changed under this mapping: see the problems')
          : t('ticketMapping.editor.noDrift', 'The published mapping still matches Jira')
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.driftFailed', 'Could not check Jira'))
      )
    }
  }

  const suggest = async () => {
    if (!spec) return
    try {
      // Send the editor's spec: suggestions must skip fields its unsaved rows
      // already map, and their ids must not collide with those rows.
      const res = await mappingApi.suggest(id, spec)
      if (res.rows.length === 0) {
        toast.info(
          t('ticketMapping.editor.noSuggestions', 'No suggestions for the unmapped fields')
        )
        return
      }
      edit({ ...spec, fields: [...spec.fields, ...res.rows] })
      toast.success(
        t('ticketMapping.editor.suggested', '{n} suggested rows added: review them', {
          n: res.rows.length,
        })
      )
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketMapping.editor.suggestFailed', 'Could not suggest rows'))
      )
    }
  }

  // Reload from Jira: read the create screen again and fit the editor's spec
  // to it (rows whose field is gone left out, required fields filled where
  // the meaning is clear). The result is an unsaved edit the admin reviews.
  const reload = async () => {
    await reloadMeta()
    if (!canManage || !spec) return
    try {
      const res = await mappingApi.suggest(id, spec)
      const fitted = normalizeSpec(res.spec)
      const before = new Set(spec.fields.map((r) => r.id))
      const filled = fitted.fields.filter((r) => !before.has(r.id)).length
      setFitNotes(res.notes ?? [])
      if ((res.notes?.length ?? 0) === 0 && filled === 0) return
      edit(fitted)
      toast.info(
        t(
          'ticketMapping.editor.fitted',
          'Fitted to Jira: {left} rows left out, {filled} fields filled in. Review, then save.',
          { left: res.notes?.length ?? 0, filled }
        )
      )
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t(
            'ticketMapping.editor.fitFailed',
            'The fields were reloaded, but the mapping could not be fitted to them'
          )
        )
      )
    }
  }

  const removeIssueRow = (issue: ValidationIssue) => {
    if (!spec) return
    edit(withoutIssueRow(spec, issue))
    setIssues((all) =>
      all.filter((i) =>
        issue.row_id
          ? i.row_id !== issue.row_id
          : !(i.field_id === issue.field_id && i.code === issue.code)
      )
    )
  }

  const mapField = async (issue: ValidationIssue) => {
    if (!spec || !issue.field_id) return
    setTab('fields')
    try {
      const res = await mappingApi.suggest(id, spec)
      const row = res.rows.find((r) => r.target.field_id === issue.field_id)
      if (row) {
        edit({ ...spec, fields: [...spec.fields, { ...row, suggested: true }] })
        setFocusRow(row.id)
        setTargetField(null)
        return
      }
    } catch {
      /* no suggestion: the admin picks the source */
    }
    setTargetField(issue.field_id)
  }

  // A field that needs the admin, mapped from the list: the server's
  // suggestion when there is one, else the admin picks the source.
  const mapFieldId = (fieldId: string) => {
    if (!spec) return
    setTab('fields')
    const sug = fieldStates.find((f) => f.field_id === fieldId)?.suggestion?.row
    if (sug) {
      edit({
        ...spec,
        fields: [...spec.fields.filter((r) => r.id !== sug.id), { ...sug, suggested: true }],
      })
      setFocusRow(sug.id)
      setTargetField(null)
      return
    }
    setTargetField(fieldId)
  }

  // Every suggestion of the checklist at once, in one edit.
  const applyAll = (fieldIds: string[]) => {
    if (!spec) return
    const rows = fieldIds
      .map((id) => fieldStates.find((f) => f.field_id === id)?.suggestion?.row)
      .filter((r): r is NonNullable<typeof r> => !!r)
    const ids = new Set(rows.map((r) => r.id))
    edit({
      ...spec,
      fields: [
        ...spec.fields.filter((r) => !ids.has(r.id)),
        ...rows.map((r) => ({ ...r, suggested: true })),
      ],
    })
  }

  // The admin picks the source of a field instead of the suggestion.
  const pickField = (fieldId: string) => {
    setTab('fields')
    setTargetField(fieldId)
  }

  // Fixes of a required field the data level leaves empty.
  const fixBlocked = (issue: ValidationIssue, how: 'template' | 'raise' | 'other') => {
    if (!spec || !issue.field_id) return
    const st = fieldStates.find((f) => f.field_id === issue.field_id)
    if (how === 'template' && st?.suggestion?.row.source.kind === 'template') {
      mapFieldId(issue.field_id)
    } else if (how === 'raise') {
      const tier = catalog?.attributes.find((a) => a.path === st?.attr)?.tier
      if (tier) setRaiseTo(tier)
    } else {
      edit(withoutIssueRow(spec, issue))
      setTab('fields')
      setTargetField(issue.field_id)
    }
  }

  const doImport = async () => {
    setImportTried(true)
    if (!profile || !importText.trim()) return
    setBusy(true)
    try {
      const res = await mappingApi.importDoc(id, importText, profile.draft_version)
      setIssues(res.issues)
      setDirty(false)
      setImportOpen(false)
      setImportText('')
      await mutate()
      toast.success(t('ticketMapping.editor.imported', 'Imported into the draft'))
    } catch (err) {
      toast.error(getErrorMessage(err, t('ticketMapping.editor.importFailed', 'Could not import')))
    } finally {
      setBusy(false)
    }
  }

  const fields = useMemo(() => meta?.fields ?? [], [meta])
  const readOnly = !canManage

  if (isLoading || (!spec && !error)) {
    return (
      <Main>
        <PageStack width="wide">
          <Skeleton className="h-10 w-80" />
          <Skeleton className="h-96 w-full" />
        </PageStack>
      </Main>
    )
  }
  if (error || !profile || !spec) {
    return (
      <Main>
        <PageStack width="wide">
          <ErrorState
            title={t('ticketMapping.list.title', 'Ticket field mapping')}
            error={error}
            onRetry={() => mutate()}
          />
        </PageStack>
      </Main>
    )
  }

  const errorCount = issues.filter((i) => i.severity === 'error').length

  // Everything but the three main actions, in one menu (a bottom sheet on a
  // phone). Delete confirms first.
  const moreItems: ActionMenuEntry[] = [
    {
      id: 'export',
      label: t('ticketMapping.editor.export', 'Export'),
      icon: Download,
      onSelect: () =>
        exportToJSON(
          exportDocument(spec, profile.object_kind, profile.project_key, profile.issue_type),
          `ticket-mapping-${profile.project_key}-${profile.object_kind}`
        ),
    },
  ]
  if (canManage) {
    moreItems.push(
      {
        id: 'import',
        label: t('ticketMapping.editor.import', 'Import'),
        icon: Upload,
        onSelect: () => setImportOpen(true),
      },
      {
        id: 'drift',
        label: t('ticketMapping.editor.drift', 'Check for Jira changes'),
        icon: TriangleAlert,
        onSelect: () => void checkDrift(),
        disabledReason:
          profile.published_version === 0
            ? t('ticketMapping.editor.driftNeedsPublish', 'Publish once first')
            : undefined,
      },
      {
        id: 'dry-run',
        label: t(
          'ticketMapping.editor.dryRun',
          'Dry run: built-in fields are used, this mapping is only logged'
        ),
        icon: FlaskConical,
        checked: profile.dry_run,
        // Turning dry run off starts Jira writes: ask first. On is one click.
        onSelect: () => (profile.dry_run ? setAskDryRunOff(true) : void setDryRun(true)),
      },
      {
        id: 'discard',
        label: t('ticketMapping.editor.discard', 'Discard draft'),
        onSelect: () => void discard(),
        disabledReason:
          profile.draft_version > 0 && !busy
            ? undefined
            : t('ticketMapping.editor.noDraft', 'No draft to discard'),
      },
      {
        id: 'delete',
        label: t('ticketMapping.editor.delete', 'Delete'),
        icon: Trash2,
        destructive: true,
        onSelect: () => setDeleteOpen(true),
      }
    )
  }

  return (
    <Main>
      <PageStack width="wide">
        <Link
          href="/settings/integrations/ticketing"
          className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden />
          {t('ticketingIntegration.page.title', 'Ticketing')}
        </Link>
        <PageHeader
          title={profile.name}
          description={
            <span className="flex flex-wrap items-center gap-2">
              <span>
                {t('ticketMapping.editor.subtitle', 'Project {key}, type {type}', {
                  key: profile.project_key,
                  type: profile.issue_type || profile.issue_type_id,
                })}
              </span>
              <Badge variant="outline">{mappingStatusText(profile, t)}</Badge>
              {profile.dry_run && (
                <Badge
                  variant="secondary"
                  title={t(
                    'ticketMapping.list.dryRunHint',
                    'Tickets use the built-in fields, this mapping is only logged'
                  )}
                >
                  <FlaskConical className="me-1 h-3 w-3" aria-hidden />
                  {t('ticketMapping.list.dryRun', 'Dry run')}
                </Badge>
              )}
            </span>
          }
        >
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" onClick={() => void verify(spec)} disabled={checking}>
              <ShieldCheck className="me-1 h-4 w-4" aria-hidden />
              {t('ticketMapping.editor.verify', 'Check')}
            </Button>
            <Button variant="outline" onClick={() => void reload()} disabled={metaLoading}>
              <RefreshCw
                className={cn('me-1 h-4 w-4', metaLoading && 'animate-spin')}
                aria-hidden
              />
              {t('ticketMapping.editor.reloadJira', 'Reload from Jira')}
            </Button>
            {canManage && (
              <Button onClick={publish} disabled={busy || errorCount > 0}>
                <Send className="me-1 h-4 w-4" aria-hidden />
                {t('ticketMapping.editor.publish', 'Publish')}
              </Button>
            )}
            <ActionMenu
              title={profile.name}
              label={t('ticketMapping.editor.moreActions', 'More actions for {name}', {
                name: profile.name,
              })}
              items={moreItems}
              trigger={
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label={t('ticketMapping.editor.moreActions', 'More actions for {name}', {
                    name: profile.name,
                  })}
                >
                  <MoreHorizontal className="h-4 w-4" aria-hidden />
                </Button>
              }
            />
          </div>
        </PageHeader>

        {profile.drifted && (
          <div
            className="mt-4 flex flex-wrap items-center gap-2 rounded-md border border-destructive/50 bg-destructive/5 p-3 text-sm"
            role="alert"
          >
            <TriangleAlert className="h-4 w-4 text-destructive" aria-hidden />
            {t(
              'ticketMapping.editor.driftBanner',
              'Jira changed under the published mapping (a field or status it uses). Fix the mapping and publish again.'
            )}
          </div>
        )}

        <NeedsYouChecklist
          states={fieldStates}
          readOnly={readOnly || !canManage}
          onApply={mapFieldId}
          onApplyAll={applyAll}
          onPick={pickField}
          onFixBlocked={(st, how) =>
            fixBlocked(
              {
                severity: 'error',
                code: 'required_minimized',
                field_id: st.field_id,
                row_id: st.row_id,
                message: '',
              },
              how
            )
          }
        />

        <div>
          <IssueList
            issues={[...issues, ...fitNotes].filter(
              (i) => fieldStates.length === 0 || !CHECKLIST_CODES.includes(i.code)
            )}
            check={checkState}
            onCheckAgain={() => void verify(spec)}
            onRemoveRow={canManage ? removeIssueRow : undefined}
            onMapField={canManage ? (i) => void mapField(i) : undefined}
            onFixBlocked={canManage ? fixBlocked : undefined}
            canUseTemplate={(i) =>
              fieldStates.find((f) => f.field_id === i.field_id)?.suggestion?.row.source.kind ===
              'template'
            }
          />
        </div>

        {!catalog ? (
          <Skeleton className="mt-6 h-96 w-full" />
        ) : (
          <Tabs value={tab} onValueChange={setTab} className="min-w-0">
            <TabsList>
              <TabsTrigger value="fields">{t('ticketMapping.tab.fields', 'Fields')}</TabsTrigger>
              <TabsTrigger value="status">{t('ticketMapping.tab.status', 'Status')}</TabsTrigger>
              <TabsTrigger value="preview">{t('ticketMapping.tab.preview', 'Preview')}</TabsTrigger>
              <TabsTrigger value="history">{t('ticketMapping.tab.history', 'History')}</TabsTrigger>
            </TabsList>
            <TabsContent value="fields" className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-4">
              <MappingSettingsBar spec={spec} onChange={edit} readOnly={readOnly} />
              {metaLoading && fields.length === 0 ? (
                <Skeleton className="h-80 w-full" />
              ) : (
                <FieldMapper
                  spec={spec}
                  onChange={edit}
                  catalog={catalog}
                  fields={fields}
                  fieldStates={fieldStates}
                  issues={issues}
                  readOnly={readOnly}
                  onMapField={canManage ? mapFieldId : undefined}
                  onPickField={canManage ? pickField : undefined}
                  onSuggest={canManage ? suggest : undefined}
                  targetFieldId={targetField}
                  onTargetDone={() => setTargetField(null)}
                  focusRowId={focusRow}
                />
              )}
            </TabsContent>
            <TabsContent value="status" className="grid min-w-0 grid-cols-[minmax(0,1fr)] gap-4">
              {canManage && profile.object_kind === 'finding' && (
                <TicketsDoNotFollowNote integrationId={profile.integration_id} />
              )}
              <WorkflowMapper
                profileId={id}
                kind={profile.object_kind}
                spec={spec}
                onChange={edit}
                catalog={catalog}
                workflow={meta?.workflow}
                issues={issues}
                readOnly={readOnly}
                dirty={dirty}
              />
            </TabsContent>
            <TabsContent value="preview" className="min-w-0">
              <MappingPreview
                profileId={id}
                kind={profile.object_kind}
                fields={fields}
                dirty={dirty}
              />
            </TabsContent>
            <TabsContent value="history">
              <MappingHistory
                profileId={id}
                onRolledBack={() => {
                  setDirty(false)
                  void mutate()
                  setTab('fields')
                }}
              />
            </TabsContent>
          </Tabs>
        )}

        {canManage && (
          <SettingsSaveBar
            dirty={dirty}
            saving={busy}
            onSave={() => void save()}
            onDiscard={() => setDirty(false)}
            summary={t('ticketMapping.editor.unsaved', 'Unsaved changes')}
          />
        )}

        <Dialog open={importOpen} onOpenChange={setImportOpen}>
          <DialogContent size="lg">
            <DialogHeader>
              <DialogTitle>{t('ticketMapping.import.title', 'Import a mapping')}</DialogTitle>
              <DialogDescription>
                {t(
                  'ticketMapping.import.description',
                  'Paste an exported JSON or YAML document. It replaces the draft; nothing is published.'
                )}
              </DialogDescription>
            </DialogHeader>
            <DialogBody>
              <FilePicker
                file={importFile}
                accept=".json,.yaml,.yml,application/json,application/yaml"
                onFile={async (f) => {
                  if (f && f.size > 256 * 1024) {
                    toast.error(
                      t('ticketMapping.import.tooLarge', 'The file is larger than 256 KiB')
                    )
                    setImportFile(null)
                    return
                  }
                  setImportFile(f)
                  if (f) setImportText(await f.text())
                }}
              />
              <Textarea
                rows={14}
                className="mt-3 font-mono text-xs"
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                aria-label={t('ticketMapping.import.document', 'Document')}
                aria-invalid={importTried && !importText.trim() ? true : undefined}
                aria-describedby={importTried && !importText.trim() ? 'tm-import-error' : undefined}
              />
              {importTried && !importText.trim() && (
                <p id="tm-import-error" className="mt-1 text-cap font-medium text-destructive">
                  {t('ticketMapping.import.required', 'Choose a file or paste the document first.')}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button variant="outline" onClick={() => setImportOpen(false)}>
                {t('ticketMapping.common.cancel', 'Cancel')}
              </Button>
              <Button onClick={doImport} disabled={busy}>
                {t('ticketMapping.import.submit', 'Import into the draft')}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>

        <ConfirmDialog
          open={raiseTo !== null}
          onOpenChange={(o) => !o && setRaiseTo(null)}
          title={t('ticketMapping.fix.raiseTitle', 'Send more data to Jira?')}
          desc={
            <span className="grid gap-2">
              <span>
                {t(
                  'ticketMapping.fix.raiseDesc',
                  'Jira will also get these values for every ticket:'
                )}
              </span>
              <span className="font-mono text-xs">
                {raiseTo && catalog
                  ? addedByLevel(catalog.attributes, spec.minimization, raiseTo).join(', ')
                  : ''}
              </span>
            </span>
          }
          confirmText={t('ticketMapping.fix.raiseBtn', 'Send more data')}
          handleConfirm={() => {
            if (raiseTo) edit({ ...spec, minimization: raiseTo })
            setRaiseTo(null)
          }}
        />
        <ConfirmDialog
          open={askDryRunOff}
          onOpenChange={setAskDryRunOff}
          title={t('confirm.ticketMapping.dryRunOffTitle', undefined, { name: profile.name })}
          desc={t('confirm.ticketMapping.dryRunOffDesc')}
          confirmText={t('confirm.ticketMapping.dryRunOffBtn')}
          handleConfirm={async () => {
            setAskDryRunOff(false)
            await setDryRun(false)
          }}
        />
        <ConfirmDialog
          open={deleteOpen}
          onOpenChange={setDeleteOpen}
          title={t('confirm.ticketMapping.deleteTitle', undefined, { name: profile.name })}
          desc={t('confirm.ticketMapping.deleteDesc')}
          confirmText={t('confirm.ticketMapping.deleteBtn')}
          destructive
          typeToConfirm={confirmName(profile.name, profile.id)}
          handleConfirm={async () => {
            try {
              await mappingApi.remove(id)
              await invalidateMappings()
              router.push('/settings/integrations/ticketing')
            } catch (err) {
              toast.error(
                getErrorMessage(
                  err,
                  t('ticketMapping.delete.failed', 'Could not delete the mapping')
                )
              )
            }
          }}
        />
      </PageStack>
    </Main>
  )
}
