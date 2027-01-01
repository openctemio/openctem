'use client'

import { ClampedText, TITLE_LINES } from '@/features/shared/components/clamped-text'
import { formatPercent } from '@/lib/format-metric'
import { useState, useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { Main } from '@/components/layout'
import { ErrorState } from '@/features/shared/components/error-state'
import {
  PageHeader,
  PageStack,
  MetricStrip,
  type MetricStripItem,
  DataTable,
  DataTableColumnHeader,
  DataTableRowActions,
  EmptyCell,
  EmptyState,
  DetailField,
  DetailFieldGrid,
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  DetailStat,
  DetailStatGrid,
  FilterSelect,
} from '@/features/shared'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Download, Eye, Pencil, ClipboardCheck, Shield } from 'lucide-react'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { toast } from 'sonner'
import { type ControlStatus, type Priority } from '@/features/compliance'
import {
  useFrameworks,
  FRAMEWORKS_KEY,
  useFrameworkControls,
  useAssessments,
  assessmentsKey,
  useUpdateAssessment,
  useComplianceStats,
  type ComplianceFrameworkApi,
  type ComplianceControlApi,
  type ComplianceAssessmentApi,
} from '@/features/compliance/api/use-compliance-api'
import { mutate as swrMutate } from '@/lib/swr-mutate'
import { exportToCsv } from '@/hooks/use-csv-export'
import { RegisterCapNote } from '@/features/shared/components/register-cap-note'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Tag } from '@/components/ui/tag'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import {
  CheckCircleGlyph,
  HalfCircleGlyph,
  RingDotGlyph,
  DashedCircleGlyph,
  SlashedCircleGlyph,
  type StatusGlyph,
} from '@/components/ui/status-glyphs'
import type { StatusTone } from '@/lib/status-colors'
import { useTranslation } from '@/context/i18n-provider'
import { ControlOwnerPicker } from '@/features/compliance/components/control-owner-picker'
import { formatDate } from '@/lib/app-locale'
import { formatCount } from '@/lib/format-metric'

// ── Local view types ──────────────────────────────────────────────────────────

interface ControlRow {
  id: string // control UUID
  frameworkId: string
  frameworkName: string
  controlId: string // e.g. "CIS 1"
  title: string
  description: string
  category: string
  status: ControlStatus
  priority?: Priority // nobody chose one: none is shown
  owner: string
  dueDate?: string
  /** Open findings mapped to the control; undefined when the server gives no count. */
  findingCount?: number
  lastAssessed?: string
  notes?: string
  assessmentId?: string // present if previously assessed
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Without an assessment, or with a state unknown here, nobody has said how the control stands. */
function mapAssessmentStatus(s: string | undefined): ControlStatus {
  if (s === 'implemented') return 'implemented'
  if (s === 'partial') return 'partial'
  if (s === 'not_implemented') return 'not_implemented'
  if (s === 'not_applicable') return 'not_applicable'
  return 'not_assessed'
}

function mapAssessmentPriority(p: string | undefined): Priority | undefined {
  if (p === 'critical') return 'critical'
  if (p === 'high') return 'high'
  if (p === 'medium') return 'medium'
  if (p === 'low') return 'low'
  return undefined
}

type Translate = ReturnType<typeof useTranslation>['t']

function statusLabel(t: Translate, status: ControlStatus): string {
  switch (status) {
    case 'implemented':
      return t('scoping.compliance.card.implemented', 'Implemented')
    case 'partial':
      return t('scoping.compliance.card.partial', 'Partial')
    case 'not_implemented':
      return t('scoping.compliance.filter.notImplemented', 'Not implemented')
    case 'not_applicable':
      return t('scoping.compliance.card.notApplicable', 'N/A')
    case 'not_assessed':
      return t('scoping.compliance.filter.notAssessed', 'Not assessed')
  }
}

function priorityLabel(t: Translate, priority: Priority): string {
  switch (priority) {
    case 'critical':
      return t('scoping.compliance.priority.critical', 'Critical')
    case 'high':
      return t('scoping.compliance.priority.high', 'High')
    case 'medium':
      return t('scoping.compliance.priority.medium', 'Medium')
    case 'low':
      return t('scoping.compliance.priority.low', 'Low')
  }
}

/**
 * Control status on the shared workflow tones (research/247 section 4): not
 * implemented is open work, partial is in progress, implemented is done and
 * not applicable is closed. A control nobody assessed is waiting for a first
 * look.
 */
const CONTROL_STATUS_TONE: Record<ControlStatus, { tone: StatusTone; icon: StatusGlyph }> = {
  not_implemented: { tone: 'open', icon: RingDotGlyph },
  partial: { tone: 'progress', icon: HalfCircleGlyph },
  implemented: { tone: 'resolved', icon: CheckCircleGlyph },
  not_applicable: { tone: 'closed', icon: SlashedCircleGlyph },
  not_assessed: { tone: 'triage', icon: DashedCircleGlyph },
}

function ControlStatusBadge({ status }: { status: ControlStatus }) {
  const { t } = useTranslation()
  const cfg = CONTROL_STATUS_TONE[status] ?? CONTROL_STATUS_TONE.not_applicable
  return (
    <StatusLozenge tone={cfg.tone} icon={cfg.icon} value={status} label={statusLabel(t, status)} />
  )
}

/** The select's value for "no priority": an item cannot have an empty one. */
const NO_PRIORITY = 'none'

/** Control priority is an ordinal classification, not a severity: a level tag. */
const CONTROL_PRIORITY_LEVEL: Record<Priority, 1 | 2 | 3 | 4> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
}

function ControlPriorityTag({ priority }: { priority?: Priority }) {
  const { t } = useTranslation()
  if (!priority) return <EmptyCell title={t('scoping.compliance.priority.notSet', 'Not set')} />
  return (
    <Tag
      variant="plain"
      level={CONTROL_PRIORITY_LEVEL[priority] ?? 2}
      label={priorityLabel(t, priority)}
    />
  )
}

/** One framework's score, from the stats the frameworks list carries. */
function FrameworkCard({
  fw,
  onOpen,
}: {
  fw: ComplianceFrameworkApi
  onOpen: (id: string) => void
}) {
  const { t } = useTranslation()
  const fwStats = fw.stats
  const total = fwStats?.TotalControls ?? fw.total_controls
  const implemented = fwStats?.Implemented ?? 0
  const partial = fwStats?.Partial ?? 0
  const notImpl = fwStats?.NotImplemented ?? 0
  const notApplicable = fwStats?.NotApplicable ?? 0
  // Nothing assessed yet: no score. "0% compliant" with 0 of 103 controls
  // assessed read as a failed audit.
  const assessed = implemented + partial + notImpl + notApplicable
  // Missing is what somebody found missing. A control nobody has assessed is
  // counted on its own, as the Controls tab lists it.
  const notAssessed = Math.max(total - assessed, 0)
  const score = assessed > 0 && total > 0 ? ((implemented + partial * 0.5) / total) * 100 : null
  const counts = [
    {
      key: 'implemented',
      label: t('scoping.compliance.card.implemented', 'Implemented'),
      value: implemented,
    },
    { key: 'partial', label: t('scoping.compliance.card.partial', 'Partial'), value: partial },
    {
      key: 'missing',
      label: t('scoping.compliance.card.missing', 'Missing'),
      value: notImpl,
      danger: true,
    },
    {
      key: 'notAssessed',
      label: t('scoping.compliance.filter.notAssessed', 'Not assessed'),
      value: notAssessed,
    },
    { key: 'na', label: t('scoping.compliance.card.notApplicable', 'N/A'), value: notApplicable },
  ]
  return (
    <Card
      role="button"
      tabIndex={0}
      aria-label={t('scoping.compliance.card.open', 'Open {name} controls', { name: fw.name })}
      className="cursor-pointer transition-shadow hover:shadow-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      onClick={() => onOpen(fw.id)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onOpen(fw.id)
        }
      }}
    >
      <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
        <div className="min-w-0 space-y-1.5">
          <CardTitle>
            <ClampedText lines={TITLE_LINES}>{fw.name}</ClampedText>
          </CardTitle>
          <CardDescription>
            <ClampedText lines={2}>{fw.description}</ClampedText>
          </CardDescription>
        </div>
        <div className="shrink-0 text-end">
          {score === null ? (
            <p className="text-sm font-medium text-muted-foreground">
              {t('scoping.compliance.card.notAssessed', 'Not assessed yet')}
            </p>
          ) : (
            <>
              <div
                className="text-figure tabular-nums" // anatomy-ok: existing framework score; only its number format changes
              >
                {formatPercent(score)}
              </div>
              <p className="text-xs text-muted-foreground">
                {t('scoping.compliance.card.compliant', 'compliant')}
              </p>
            </>
          )}
        </div>
      </CardHeader>
      <CardContent>
        <Progress value={score ?? 0} className="mb-4" />
        {assessed === 0 ? (
          // empty-state-ok: under the score, says how many wait (nothing is known, so nothing is missing)
          <p className="text-xs text-muted-foreground">
            {t(
              'scoping.compliance.card.noneAssessed',
              '{count, plural, one {# control, none assessed yet} other {# controls, none assessed yet}}',
              { count: total }
            )}
          </p>
        ) : (
          <p className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
            {counts.map((c) => (
              <span key={c.key}>
                <span
                  className={`font-medium tabular-nums ${c.danger && c.value > 0 ? 'text-destructive' : 'text-foreground'}`}
                >
                  {c.value}
                </span>{' '}
                {c.label}
              </span>
            ))}
          </p>
        )}
      </CardContent>
    </Card>
  )
}

export default function CompliancePage() {
  const { t } = useTranslation()
  // ── API data ──────────────────────────────────────────────────────────────
  const {
    data: frameworksData,
    isLoading: loadingFrameworks,
    error: frameworksError,
    mutate: retryFrameworks,
  } = useFrameworks()
  const { data: apiStats, error: statsError, mutate: retryStats } = useComplianceStats()

  // Both tabs start from the frameworks: without them neither has a list.
  const frameworksFailed =
    frameworksError && !frameworksData ? (
      <ErrorState
        title={t('scoping.compliance.frameworksErrorTitle', 'frameworks')}
        error={frameworksError}
        onRetry={() => void retryFrameworks()}
      />
    ) : null

  const frameworks = useMemo(() => frameworksData?.data ?? [], [frameworksData])

  // Selected framework for controls tab
  // Filters and the active tab live in the URL so a view can be linked.
  const [selectedFrameworkId, setSelectedFrameworkId] = useUrlFilter('framework', '')
  const [statusParam, setSelectedStatus] = useUrlFilter('status', 'all')
  const selectedStatus = statusParam as ControlStatus | 'all'
  const [tabParam, setTab] = useUrlFilter('tab', 'frameworks')
  const activeTab = tabParam === 'controls' ? 'controls' : 'frameworks'
  const [viewRequirement, setViewRequirement] = useState<ControlRow | null>(null)
  const [editRequirement, setEditRequirement] = useState<ControlRow | null>(null)

  const [formData, setFormData] = useState({
    status: 'partial' as ControlStatus,
    priority: '' as Priority | '',
    owner: '',
    dueDate: '',
    notes: '',
  })

  // The Controls tab always lists one framework: the one in the address, else
  // the first one, which the filter then shows by its name.
  // Only the Controls tab shows them: the Frameworks tab (the default) reads
  // each framework's own stats, so loading both lists there only cost two
  // requests on every visit.
  const activeFrameworkId =
    selectedFrameworkId && selectedFrameworkId !== 'all'
      ? selectedFrameworkId
      : (frameworks[0]?.id ?? '')
  const controlsFrameworkId = activeTab === 'controls' ? activeFrameworkId : ''
  const {
    data: controlsData,
    isLoading: loadingControls,
    error: controlsError,
    mutate: retryControls,
  } = useFrameworkControls(controlsFrameworkId)
  // Without the assessments every control would read "Not assessed", so
  // the list waits for them and shows their error as its own.
  const {
    data: assessmentsData,
    isLoading: loadingAssessments,
    error: assessmentsError,
    mutate: retryAssessments,
  } = useAssessments(controlsFrameworkId)
  const listError = controlsError ?? (assessmentsData ? undefined : assessmentsError)

  // Build control rows by merging controls + assessments
  const controlRows: ControlRow[] = useMemo(() => {
    const controls: ComplianceControlApi[] = controlsData?.data ?? []
    const assessments: ComplianceAssessmentApi[] = assessmentsData?.data ?? []
    const fw = frameworks.find((f) => f.id === activeFrameworkId)
    const fwName = fw?.name ?? ''

    // Index assessments by control_id
    const assessmentByControlId = new Map<string, ComplianceAssessmentApi>()
    for (const a of assessments) {
      assessmentByControlId.set(a.control_id, a)
    }

    return controls.map((c) => {
      const a = assessmentByControlId.get(c.id)
      return {
        id: c.id,
        frameworkId: c.framework_id,
        frameworkName: fwName,
        controlId: c.control_id,
        title: c.title,
        description: c.description,
        category: c.category,
        status: mapAssessmentStatus(a?.status),
        priority: mapAssessmentPriority(a?.priority),
        owner: a?.owner ?? '',
        dueDate: a?.due_date,
        findingCount: c.finding_count,
        lastAssessed: a?.assessed_at,
        notes: a?.notes,
        assessmentId: a?.id,
      }
    })
  }, [controlsData, assessmentsData, frameworks, activeFrameworkId])

  // No column for a count the person is not given.
  const showFindings = controlRows.some((row) => row.findingCount !== undefined)

  const filteredRows = useMemo(() => {
    return controlRows.filter((row) => {
      if (selectedStatus !== 'all' && row.status !== selectedStatus) return false
      return true
    })
  }, [controlRows, selectedStatus])

  const stats = useMemo(() => {
    return {
      totalFrameworks: apiStats?.total_frameworks ?? frameworks.length,
      totalControls: apiStats?.total_controls ?? 0,
    }
  }, [apiStats, frameworks])

  // On the Controls tab both figures are about the listed framework, counted
  // by the server over every control of it. The Frameworks tab shows the total
  // over all frameworks; the API has no such count of implemented controls.
  const listedFramework = frameworks.find((f) => f.id === controlsFrameworkId)

  // Update assessment mutation (keyed per control)
  const { trigger: updateAssessment, isMutating: isSaving } = useUpdateAssessment(
    editRequirement?.id ?? ''
  )

  const handleEditSave = async () => {
    if (!editRequirement) return
    try {
      await updateAssessment({
        framework_id: editRequirement.frameworkId,
        status: formData.status,
        // An emptied field is sent empty: the server clears it. A field left
        // out would keep the stored value.
        priority: formData.priority,
        owner: formData.owner,
        notes: formData.notes,
        due_date: formData.dueDate,
      })
      // Invalidate the assessments and the frameworks' stats
      await Promise.all([
        swrMutate(assessmentsKey(editRequirement.frameworkId)),
        swrMutate(FRAMEWORKS_KEY),
      ])
      toast.success(t('scoping.compliance.edit.saved', 'Control assessment updated'))
      setEditRequirement(null)
    } catch {
      toast.error(t('scoping.compliance.edit.saveFailed', 'Could not save the assessment'))
    }
  }

  // Without the assessments every row would be written as "Not assessed".
  const exportReady =
    activeTab === 'frameworks' ? !!frameworksData : !!controlsData && !!assessmentsData

  const handleExport = () => {
    if (!exportReady) return
    // The Frameworks tab exports what it shows: one row per framework with
    // its counts. The Controls tab exports the controls of the framework it
    // lists, as filtered.
    if (activeTab === 'frameworks') {
      exportToCsv(
        frameworks,
        [
          {
            header: t('scoping.compliance.export.framework', 'Framework'),
            accessor: (f) => f.name,
          },
          {
            header: t('scoping.compliance.export.controls', 'Controls'),
            accessor: (f) => f.stats?.TotalControls ?? f.total_controls,
          },
          {
            header: t('scoping.compliance.card.implemented', 'Implemented'),
            accessor: (f) => f.stats?.Implemented ?? 0,
          },
          {
            header: t('scoping.compliance.card.partial', 'Partial'),
            accessor: (f) => f.stats?.Partial ?? 0,
          },
          {
            header: t('scoping.compliance.card.missing', 'Missing'),
            accessor: (f) => f.stats?.NotImplemented ?? 0,
          },
          {
            header: t('scoping.compliance.card.notApplicable', 'N/A'),
            accessor: (f) => f.stats?.NotApplicable ?? 0,
          },
          {
            header: t('scoping.compliance.filter.notAssessed', 'Not assessed'),
            accessor: (f) => f.stats?.NotAssessed ?? '',
          },
        ],
        'compliance-frameworks',
        t
      )
      return
    }
    exportToCsv(
      filteredRows,
      [
        {
          header: t('scoping.compliance.column.framework', 'Framework'),
          accessor: (r) => r.frameworkName,
        },
        {
          header: t('scoping.compliance.column.controlId', 'Control ID'),
          accessor: (r) => r.controlId,
        },
        { header: t('scoping.compliance.column.title', 'Title'), accessor: (r) => r.title },
        {
          header: t('scoping.compliance.column.category', 'Category'),
          accessor: (r) => r.category,
        },
        {
          header: t('scoping.compliance.column.status', 'Status'),
          accessor: (r) => statusLabel(t, r.status),
        },
        {
          header: t('scoping.compliance.column.priority', 'Priority'),
          accessor: (r) => (r.priority ? priorityLabel(t, r.priority) : ''),
        },
        { header: t('scoping.compliance.column.owner', 'Owner'), accessor: (r) => r.owner },
        {
          header: t('scoping.compliance.column.dueDate', 'Due date'),
          accessor: (r) => r.dueDate ?? '',
        },
        ...(showFindings
          ? [
              {
                header: t('scoping.compliance.column.findings', 'Findings'),
                accessor: (r: ControlRow) => r.findingCount ?? '',
              },
            ]
          : []),
      ],
      'compliance-controls',
      t
    )
  }

  const openEdit = (req: ControlRow) => {
    setFormData({
      status: req.status,
      priority: req.priority ?? '',
      owner: req.owner,
      dueDate: req.dueDate ? req.dueDate.split('T')[0] : '',
      notes: req.notes || '',
    })
    setEditRequirement(req)
  }

  const metrics: MetricStripItem[] = [
    {
      key: 'frameworks',
      label: t('scoping.compliance.metric.frameworks', 'Frameworks'),
      value: stats.totalFrameworks,
      href: '/compliance?tab=frameworks',
    },
    {
      key: 'controls',
      label: t('scoping.compliance.metric.controls', 'Controls'),
      value:
        activeTab === 'controls'
          ? (listedFramework?.stats?.TotalControls ??
            listedFramework?.total_controls ??
            controlsData?.total ??
            '—')
          : stats.totalControls,
      hint: listedFramework?.stats
        ? t('scoping.compliance.metric.implemented', '{count} implemented', {
            count: listedFramework.stats.Implemented,
          })
        : undefined,
      href: '/compliance?tab=controls',
    },
  ]

  const columns: ColumnDef<ControlRow>[] = [
    {
      accessorKey: 'title',
      meta: { kind: 'name' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('scoping.compliance.column.control', 'Control')}
        />
      ),
      cell: ({ row }) => (
        <div className="min-w-0">
          <p className="truncate font-medium">{row.original.title}</p>
          <p className="truncate text-xs text-muted-foreground">
            <span className="font-mono">{row.original.controlId}</span>
            {row.original.category ? `, ${row.original.category}` : ''}
          </p>
        </div>
      ),
    },
    {
      accessorKey: 'frameworkName',
      meta: { kind: 'status' },
      header: t('scoping.compliance.column.framework', 'Framework'),
      cell: ({ row }) => <Tag label={row.original.frameworkName} />,
    },
    {
      accessorKey: 'status',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('scoping.compliance.column.status', 'Status')}
        />
      ),
      cell: ({ row }) => <ControlStatusBadge status={row.original.status} />,
    },
    {
      accessorKey: 'priority',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('scoping.compliance.column.priority', 'Priority')}
        />
      ),
      cell: ({ row }) => <ControlPriorityTag priority={row.original.priority} />,
    },
    ...(showFindings
      ? [
          {
            accessorKey: 'findingCount',
            meta: { kind: 'number' },
            header: ({ column }) => (
              <DataTableColumnHeader
                column={column}
                title={t('scoping.compliance.column.findings', 'Findings')}
              />
            ),
            cell: ({ row }) =>
              row.original.findingCount === undefined ? null : (
                <span className="text-sm tabular-nums text-muted-foreground">
                  {formatCount(row.original.findingCount)}
                </span>
              ),
          } satisfies ColumnDef<ControlRow>,
        ]
      : []),
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableSorting: false,
      enableHiding: false,
      cell: ({ row }) => (
        <DataTableRowActions
          title={row.original.title}
          label={t('common.rowActions.actionsFor', 'Actions for {name}', {
            name: row.original.title,
          })}
          actions={[
            {
              label: t('scoping.compliance.action.viewDetails', 'View details'),
              icon: Eye,
              onClick: () => setViewRequirement(row.original),
            },
            {
              label: t('scoping.compliance.action.updateStatus', 'Update status'),
              icon: Pencil,
              onClick: () => openEdit(row.original),
            },
          ]}
        />
      ),
    },
  ]

  // Two filter dimensions: dropdowns in the table toolbar.
  const filterSelects = (
    <>
      <FilterSelect
        label={t('scoping.compliance.filter.framework', 'Framework')}
        value={activeFrameworkId}
        clearable={false}
        options={frameworks.map((fw) => ({ value: fw.id, label: fw.name }))}
        onChange={setSelectedFrameworkId}
      />
      <FilterSelect
        label={t('scoping.compliance.filter.status', 'Status')}
        value={selectedStatus}
        allValue="all"
        allLabel={t('scoping.compliance.filter.allStatuses', 'All statuses')}
        options={[
          { value: 'implemented', label: t('scoping.compliance.card.implemented', 'Implemented') },
          { value: 'partial', label: t('scoping.compliance.card.partial', 'Partial') },
          {
            value: 'not_implemented',
            label: t('scoping.compliance.filter.notImplemented', 'Not implemented'),
          },
          { value: 'not_applicable', label: t('scoping.compliance.card.notApplicable', 'N/A') },
          {
            value: 'not_assessed',
            label: t('scoping.compliance.filter.notAssessed', 'Not assessed'),
          },
        ]}
        onChange={(v) => setSelectedStatus(v || 'all')}
      />
    </>
  )

  return (
    <>
      <Main>
        <PageStack>
          <PageHeader
            title={t('scoping.compliance.title', 'Compliance')}
            description={t(
              'scoping.compliance.description',
              "How far each compliance framework's controls are implemented."
            )}
          >
            <Button
              iconOnlyBelow="sm"
              variant="outline"
              size="sm"
              onClick={handleExport}
              disabled={!exportReady}
            >
              <Download className="h-4 w-4 sm:me-2" />
              <span className="sr-only sm:not-sr-only">
                {t('scoping.compliance.export.button', 'Export')}
              </span>
            </Button>
          </PageHeader>

          <Tabs
            value={activeTab}
            onValueChange={(v) => setTab(v === 'controls' ? 'controls' : 'frameworks')}
          >
            <TabsList>
              <TabsTrigger value="frameworks">
                {t('scoping.compliance.tab.frameworks', 'Frameworks')}
              </TabsTrigger>
              <TabsTrigger value="controls">
                {t('scoping.compliance.tab.controls', 'Controls')}
              </TabsTrigger>
            </TabsList>

            {statsError && !apiStats ? (
              <ErrorState
                title={t('scoping.compliance.statsErrorTitle', 'compliance summary')}
                error={statsError}
                onRetry={() => void retryStats()}
              />
            ) : (
              <MetricStrip
                error={statsError && !apiStats ? statsError : undefined}
                items={metrics}
                listFirst
                listEmpty={!loadingFrameworks && !frameworksError && frameworks.length === 0}
              />
            )}

            <TabsContent value="frameworks">
              {loadingFrameworks ? (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {Array.from({ length: 2 }).map((_, i) => (
                    <Skeleton key={i} className="h-48 rounded-xl" />
                  ))}
                </div>
              ) : frameworksFailed ? (
                frameworksFailed
              ) : frameworks.length === 0 ? (
                <EmptyState
                  icon={Shield}
                  title={t('scoping.compliance.noFrameworks.title', 'No frameworks yet')}
                  description={t(
                    'scoping.compliance.noFrameworks.description',
                    'Compliance frameworks appear here once they are configured.'
                  )}
                />
              ) : (
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  {frameworks.map((fw) => (
                    <FrameworkCard
                      key={fw.id}
                      fw={fw}
                      onOpen={(id) => {
                        setSelectedFrameworkId(id)
                        setTab('controls')
                      }}
                    />
                  ))}
                </div>
              )}
            </TabsContent>

            <TabsContent value="controls">
              {loadingFrameworks || loadingControls || loadingAssessments ? (
                <div className="space-y-2">
                  {Array.from({ length: 5 }).map((_, i) => (
                    <Skeleton key={i} className="h-12 w-full" />
                  ))}
                </div>
              ) : frameworksFailed && !activeFrameworkId ? (
                frameworksFailed
              ) : controlRows.length === 0 && !listError ? (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center gap-2">{filterSelects}</div>
                  <EmptyState
                    icon={ClipboardCheck}
                    title={t('scoping.compliance.noControls.title', 'No controls in {name}', {
                      name: frameworks.find((f) => f.id === activeFrameworkId)?.name ?? '',
                    })}
                    description={t(
                      'scoping.compliance.noControls.description',
                      'Pick another framework above to see its controls.'
                    )}
                  />
                </div>
              ) : (
                <DataTable
                  columns={columns}
                  data={assessmentsData ? filteredRows : []}
                  error={listError}
                  onRetry={() => {
                    void retryControls()
                    void retryAssessments()
                  }}
                  errorTitle={t('scoping.compliance.errorTitle', 'controls')}
                  searchPlaceholder={t('scoping.compliance.search', 'Search controls…')}
                  toolbarStart={filterSelects}
                  onRowClick={setViewRequirement}
                  emptyMessage={t(
                    'scoping.compliance.noMatch.title',
                    'No controls match these filters'
                  )}
                  emptyDescription={t(
                    'scoping.compliance.noMatch.description',
                    'Try a different status.'
                  )}
                />
              )}
              <RegisterCapNote pages={controlsData} />
            </TabsContent>
          </Tabs>
        </PageStack>
      </Main>

      {/* View drawer (shared detail-drawer frame) */}
      {viewRequirement && (
        <DetailSheet
          open
          onOpenChange={(open) => !open && setViewRequirement(null)}
          header={
            <DetailHeader
              title={viewRequirement.title}
              badges={
                <>
                  <ControlStatusBadge status={viewRequirement.status} />
                  <ControlPriorityTag priority={viewRequirement.priority} />
                </>
              }
              meta={[viewRequirement.frameworkName, viewRequirement.controlId]}
              actions={
                <Button size="sm" onClick={() => openEdit(viewRequirement)}>
                  <Pencil className="h-4 w-4" />
                  {t('scoping.compliance.action.updateStatus', 'Update status')}
                </Button>
              }
              onClose={() => setViewRequirement(null)}
            />
          }
        >
          <div className="space-y-5">
            {viewRequirement.findingCount !== undefined && (
              <DetailStatGrid aria-label={t('scoping.compliance.detail.keyNumbers', 'Key numbers')}>
                <DetailStat
                  label={t('scoping.compliance.detail.openFindings', 'Open findings')}
                  value={viewRequirement.findingCount}
                  tone={viewRequirement.findingCount > 0 ? 'destructive' : 'default'}
                />
              </DetailStatGrid>
            )}

            <DetailSections>
              {viewRequirement.description && (
                <DetailSection title={t('scoping.compliance.detail.description', 'Description')}>
                  <p className="text-sm text-muted-foreground">{viewRequirement.description}</p>
                </DetailSection>
              )}

              <DetailSection title={t('scoping.compliance.detail.assessment', 'Assessment')}>
                <DetailFieldGrid>
                  <DetailField label={t('scoping.compliance.column.owner', 'Owner')}>
                    {viewRequirement.owner || '—'}
                  </DetailField>
                  {viewRequirement.dueDate && (
                    <DetailField label={t('scoping.compliance.column.dueDate', 'Due date')}>
                      {formatDate(new Date(viewRequirement.dueDate))}
                    </DetailField>
                  )}
                  {viewRequirement.lastAssessed && (
                    <DetailField
                      label={t('scoping.compliance.detail.lastAssessed', 'Last assessed')}
                    >
                      {formatDate(new Date(viewRequirement.lastAssessed))}
                    </DetailField>
                  )}
                </DetailFieldGrid>
              </DetailSection>

              {viewRequirement.notes && (
                <DetailSection title={t('scoping.compliance.detail.notes', 'Notes')}>
                  <p className="text-sm whitespace-pre-wrap text-muted-foreground">
                    {viewRequirement.notes}
                  </p>
                </DetailSection>
              )}
            </DetailSections>
          </div>
        </DetailSheet>
      )}

      {/* Edit Dialog */}
      <Dialog open={!!editRequirement} onOpenChange={(open) => !open && setEditRequirement(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('scoping.compliance.edit.title', 'Update control status')}</DialogTitle>
            <DialogDescription>
              {editRequirement && `${editRequirement.frameworkName}, ${editRequirement.controlId}`}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-2">
                  <Label htmlFor="control-status">
                    {t('scoping.compliance.column.status', 'Status')}
                  </Label>
                  <Select
                    value={formData.status}
                    onValueChange={(v) => setFormData({ ...formData, status: v as ControlStatus })}
                  >
                    <SelectTrigger id="control-status">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="implemented">{statusLabel(t, 'implemented')}</SelectItem>
                      <SelectItem value="partial">{statusLabel(t, 'partial')}</SelectItem>
                      <SelectItem value="not_implemented">
                        {statusLabel(t, 'not_implemented')}
                      </SelectItem>
                      <SelectItem value="not_applicable">
                        {statusLabel(t, 'not_applicable')}
                      </SelectItem>
                      <SelectItem value="not_assessed">{statusLabel(t, 'not_assessed')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-2">
                  <Label htmlFor="control-priority">
                    {t('scoping.compliance.column.priority', 'Priority')}
                  </Label>
                  <Select
                    value={formData.priority || NO_PRIORITY}
                    onValueChange={(v) =>
                      setFormData({
                        ...formData,
                        priority: v === NO_PRIORITY ? '' : (v as Priority),
                      })
                    }
                  >
                    <SelectTrigger id="control-priority">
                      <SelectValue
                        placeholder={t('scoping.compliance.priority.notSet', 'Not set')}
                      />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value={NO_PRIORITY}>
                        {
                          t(
                            'scoping.compliance.priority.notSet',
                            'Not set'
                          ) /* empty-mark-ok: a choice in the list */
                        }
                      </SelectItem>
                      <SelectItem value="critical">{priorityLabel(t, 'critical')}</SelectItem>
                      <SelectItem value="high">{priorityLabel(t, 'high')}</SelectItem>
                      <SelectItem value="medium">{priorityLabel(t, 'medium')}</SelectItem>
                      <SelectItem value="low">{priorityLabel(t, 'low')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="control-owner">
                  {t('scoping.compliance.column.owner', 'Owner')}
                </Label>
                <ControlOwnerPicker
                  id="control-owner"
                  value={formData.owner}
                  onChange={(owner) => setFormData({ ...formData, owner })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="control-due">
                  {t('scoping.compliance.column.dueDate', 'Due date')}
                </Label>
                <Input
                  id="control-due"
                  type="date"
                  value={formData.dueDate}
                  onChange={(e) => setFormData({ ...formData, dueDate: e.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="control-notes">
                  {t('scoping.compliance.detail.notes', 'Notes')}
                </Label>
                <Textarea
                  id="control-notes"
                  value={formData.notes}
                  onChange={(e) => setFormData({ ...formData, notes: e.target.value })}
                  rows={3}
                />
              </div>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditRequirement(null)}>
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleEditSave} disabled={isSaving}>
              {isSaving
                ? t('scoping.compliance.edit.saving', 'Saving…')
                : t('scoping.compliance.edit.save', 'Save changes')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
