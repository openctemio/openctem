'use client'

import { summarizeControlTests } from '@/features/controls/lib/control-test-summary'
import { clampRate, formatRate, formatPercent } from '@/lib/format-metric'
import { useMemo, useRef, useState } from 'react'
import { useUrlFilter } from '@/hooks/use-url-param'
import type { ColumnDef } from '@tanstack/react-table'
import { Main } from '@/components/layout'
import {
  PageHeader,
  PageStack,
  MetricStrip,
  type MetricStripItem,
  DataTable,
  DataTableColumnHeader,
  CappedNotice,
  EmptyState,
} from '@/features/shared'
import { ValidationCoverageCard } from '@/features/validation/components/validation-coverage-card'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { SEVERITY_BADGE_SOFT } from '@/lib/severity-colors'
import { Button } from '@/components/ui/button'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogForm,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { ShieldCheck, Plus, FlaskConical } from 'lucide-react'
import {
  useControlTests,
  useControlTestStats,
  useCreateControlTest,
  useRecordControlTestResult,
  useSimulations,
  type ControlTest,
  type FrameworkStats,
} from '@/features/simulation/api/use-simulation-api'
import { CONTROL_TEST_RESULTS } from '@/features/simulation/vocabulary'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { Can } from '@/lib/permissions'
import { getErrorMessage } from '@/lib/api/error-handler'
import { GatedButton } from '@/features/shared/components/gated-button'
import { useRouteGate } from '@/features/shared/hooks/use-route-gate'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { toast } from 'sonner'
import { mutate } from '@/lib/swr-mutate'
import { useTranslation } from '@/context/i18n-provider'
import { formatDateSafe } from '@/lib/format-date'
import { EmptyCell } from '@/features/shared/components/empty-cell'

// ─────────────────────────────────────────────────────────
// Status config
// ─────────────────────────────────────────────────────────

// Theme tokens only: a failed control is the one state worth colouring.
function ControlStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation()
  const label = t(`validation.controlTesting.status.${status}`, status.replace(/_/g, ' '))
  if (status === 'pass')
    return (
      <Badge variant="secondary" className="capitalize">
        {label}
      </Badge>
    )
  return (
    <Badge
      variant="outline"
      className={
        status === 'fail'
          ? 'capitalize text-destructive'
          : status === 'partial'
            ? 'capitalize'
            : 'capitalize text-muted-foreground'
      }
    >
      {label}
    </Badge>
  )
}

const riskColors: Record<string, string> = { ...SEVERITY_BADGE_SOFT }

// ─────────────────────────────────────────────────────────
// Framework card
// ─────────────────────────────────────────────────────────

function FrameworkCard({ stats }: { stats: FrameworkStats }) {
  const { t } = useTranslation()
  const total = stats.total || 1
  const passRate = (stats.passed / total) * 100
  const noneTested = stats.passed + stats.failed === 0

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardDescription>{stats.framework}</CardDescription>
        {noneTested ? (
          // Nothing tested yet: say so in words, never a big dash as the headline.
          <CardTitle className="text-muted-foreground">
            {t('validation.controlTesting.notTestedYet', 'Not tested yet')}
          </CardTitle>
        ) : (
          <CardTitle
            className="text-figure tabular-nums" // anatomy-ok: existing figure; only its text is translated
          >
            {t('validation.controlTesting.passing', '{pct} passing', {
              pct: formatPercent(passRate),
            })}
          </CardTitle>
        )}
      </CardHeader>
      <CardContent>
        <Progress value={passRate} className="mb-2 h-2" />
        <div className="flex gap-3 text-xs tabular-nums text-muted-foreground">
          <span>
            {t('validation.controlTesting.passCount', '{count} pass', { count: stats.passed })}
          </span>
          <span className={stats.failed > 0 ? 'text-destructive' : undefined}>
            {t('validation.controlTesting.failCount', '{count} fail', { count: stats.failed })}
          </span>
          <span>
            {t('validation.controlTesting.untestedCount', '{count} untested', {
              count: stats.untested,
            })}
          </span>
        </div>
      </CardContent>
    </Card>
  )
}

// ─────────────────────────────────────────────────────────
// MITRE technique coverage (derived from simulations)
// ─────────────────────────────────────────────────────────

type TFn = ReturnType<typeof useTranslation>['t']

interface MitreCoverage {
  techniqueId: string
  techniqueName: string
  tactic: string
  /** Mean detection rate of the technique's simulations, a fraction in 0..1. */
  detectionRate: number
  /** Mean prevention rate, a fraction in 0..1. */
  preventionRate: number
  simulationCount: number
}

function getMitreColumns(t: TFn): ColumnDef<MitreCoverage>[] {
  return [
    {
      accessorKey: 'techniqueName',
      meta: { kind: 'name' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.technique', 'Technique')}
        />
      ),
      cell: ({ row }) => (
        <div>
          <p className="text-sm font-medium">
            {row.original.techniqueName || row.original.techniqueId}
          </p>
          <p className="font-mono text-xs text-muted-foreground">{row.original.techniqueId}</p>
        </div>
      ),
    },
    {
      accessorKey: 'tactic',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.tactic', 'Tactic')}
        />
      ),
      cell: ({ row }) => (
        <Badge variant="outline" className="capitalize">
          {row.original.tactic.replace(/_/g, ' ')}
        </Badge>
      ),
    },
    {
      accessorKey: 'detectionRate',
      meta: { kind: 'number' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.detectionRate', 'Detection rate')}
        />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Progress value={clampRate(row.original.detectionRate) * 100} className="h-1.5 w-20" />
          <span className="text-xs tabular-nums text-muted-foreground">
            {formatRate(row.original.detectionRate)}
          </span>
        </div>
      ),
    },
    {
      accessorKey: 'preventionRate',
      meta: { kind: 'number' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.preventionRate', 'Prevention rate')}
        />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Progress value={clampRate(row.original.preventionRate) * 100} className="h-1.5 w-20" />
          <span className="text-xs tabular-nums text-muted-foreground">
            {formatRate(row.original.preventionRate)}
          </span>
        </div>
      ),
    },
    {
      accessorKey: 'simulationCount',
      meta: { kind: 'number' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.simulations', 'Simulations')}
        />
      ),
      cell: ({ row }) => (
        <span className="text-sm tabular-nums text-muted-foreground">
          {row.original.simulationCount}
        </span>
      ),
    },
  ]
}

// ─────────────────────────────────────────────────────────
// Control tests table
// ─────────────────────────────────────────────────────────

/** The row's "Record result" action; owns its dialog so each row opens its own. */
function RecordResultAction({ ct }: { ct: ControlTest }) {
  const { t } = useTranslation()
  const [recordOpen, setRecordOpen] = useState(false)
  return (
    <Can route="PATCH /api/v1/control-tests/{id}/result">
      <Button
        iconOnlyBelow="sm"
        variant="ghost"
        size="sm"
        onClick={() => setRecordOpen(true)}
        aria-label={t('validation.controlTesting.recordAria', 'Record a test result for {name}', {
          name: ct.name,
        })}
      >
        <FlaskConical className="size-4" />
        <span className="ms-1 hidden sm:inline">
          {t('validation.controlTesting.recordResult', 'Record result')}
        </span>
      </Button>
      <RecordResultDialog ct={ct} open={recordOpen} onOpenChange={setRecordOpen} />
    </Can>
  )
}

function getControlColumns(t: TFn): ColumnDef<ControlTest>[] {
  return [
    {
      accessorKey: 'name',
      meta: { kind: 'name' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.control', 'Control')}
        />
      ),
      cell: ({ row }) => (
        <div>
          <p className="font-medium">{row.original.name}</p>
          <p className="text-xs text-muted-foreground">{row.original.control_id}</p>
        </div>
      ),
    },
    {
      accessorKey: 'framework',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.framework', 'Framework')}
        />
      ),
      cell: ({ row }) => <Badge variant="outline">{row.original.framework}</Badge>,
    },
    {
      accessorKey: 'category',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.category', 'Category')}
        />
      ),
      cell: ({ row }) =>
        row.original.category ? (
          <Badge variant="outline">{row.original.category}</Badge>
        ) : (
          <EmptyCell />
        ),
    },
    {
      accessorKey: 'risk_level',
      meta: { kind: 'severity' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.risk', 'Risk')}
        />
      ),
      cell: ({ row }) => (
        <Badge
          variant="outline"
          className={`capitalize ${riskColors[row.original.risk_level] ?? ''}`}
        >
          {t(`validation.controlTesting.risk.${row.original.risk_level}`, row.original.risk_level)}
        </Badge>
      ),
    },
    {
      accessorKey: 'status',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.status', 'Status')}
        />
      ),
      cell: ({ row }) => <ControlStatusBadge status={row.original.status} />,
    },
    {
      accessorKey: 'last_tested_at',
      meta: { kind: 'date' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('validation.controlTesting.col.lastTested', 'Last tested')}
        />
      ),
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.last_tested_at
            ? formatDateSafe(row.original.last_tested_at)
            : t('validation.controlTesting.never', 'Never')}
        </span>
      ),
    },
    {
      id: 'actions',
      // A labelled button: the column is as wide as it ("Record result" was
      // cut past the table's edge in the 48 px icon column).
      meta: { kind: 'decisions' },
      enableSorting: false,
      enableHiding: false,
      cell: ({ row }) => <RecordResultAction ct={row.original} />,
    },
  ]
}

// ─────────────────────────────────────────────────────────
// Record test result dialog
// ─────────────────────────────────────────────────────────

function RecordResultDialog({
  ct,
  open,
  onOpenChange,
}: {
  ct: ControlTest
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const [status, setStatus] = useState<string>('')
  const [missingResult, setMissingResult] = useState<string | undefined>()
  const [evidence, setEvidence] = useState('')
  const [notes, setNotes] = useState('')

  const { trigger: recordResult, isMutating } = useRecordControlTestResult(ct.id)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!status) {
      setMissingResult(t('validation.controlTesting.resultRequired', 'Choose a result.'))
      return
    }
    try {
      await recordResult({ status, evidence, notes })
      toast.success(t('validation.controlTesting.recorded', 'Test result recorded'))
      await mutate(
        (key: unknown) => typeof key === 'string' && key.startsWith('/api/v1/control-tests'),
        undefined,
        { revalidate: true }
      )
      onOpenChange(false)
      setEvidence('')
      setNotes('')
      setStatus('')
      setMissingResult(undefined)
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('validation.controlTesting.recordFailed', 'Could not record the test result')
        )
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('validation.controlTesting.recordTitle', 'Record test result')}
          </DialogTitle>
          <DialogDescription>
            {ct.name}
            {ct.control_id ? `, ${ct.control_id}` : ''}
          </DialogDescription>
        </DialogHeader>

        <DialogForm onSubmit={handleSubmit}>
          <DialogBody className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="ct-result">
                {t('validation.controlTesting.field.result', 'Result')}
              </Label>
              <Select
                value={status}
                onValueChange={(v) => {
                  setStatus(v)
                  setMissingResult(undefined)
                }}
              >
                <SelectTrigger
                  id="ct-result"
                  className="cursor-pointer"
                  aria-required
                  {...fieldErrorProps('ct-result', missingResult).control}
                >
                  <SelectValue
                    placeholder={t(
                      'validation.controlTesting.resultPlaceholder',
                      'Choose a result'
                    )}
                  />
                </SelectTrigger>
                <SelectContent>
                  {CONTROL_TEST_RESULTS.map((r) => (
                    <SelectItem key={r.value} value={r.value} className="cursor-pointer">
                      {t(`validation.controlTesting.status.${r.value}`, r.label)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <FieldError {...fieldErrorProps('ct-result', missingResult).message} />
            </div>

            {ct.expected_result ? (
              <div className="grid gap-1">
                <Label className="text-muted-foreground text-xs">
                  {t('validation.controlTesting.field.expected', 'Expected result')}
                </Label>
                <p className="text-sm">{ct.expected_result}</p>
              </div>
            ) : null}

            <div className="grid gap-2">
              <Label htmlFor="ct-evidence">
                {t('validation.controlTesting.field.evidence', 'Evidence')}
              </Label>
              <Textarea
                id="ct-evidence"
                value={evidence}
                onChange={(e) => setEvidence(e.target.value)}
                placeholder={t(
                  'validation.controlTesting.field.evidencePlaceholder',
                  'What was observed, and where it can be checked'
                )}
                rows={3}
              />
            </div>

            <div className="grid gap-2">
              <Label htmlFor="ct-notes">
                {t('validation.controlTesting.field.notes', 'Notes')}
              </Label>
              <Textarea
                id="ct-notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={2}
              />
            </div>
          </DialogBody>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              className="cursor-pointer"
              onClick={() => onOpenChange(false)}
            >
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isMutating} className="cursor-pointer">
              {isMutating
                ? t('validation.controlTesting.recording', 'Recording…')
                : t('validation.controlTesting.recordResult', 'Record result')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

// ─────────────────────────────────────────────────────────
// Create control test dialog
// ─────────────────────────────────────────────────────────

// Stored values stay as-is; only the labels are translated.
const FRAMEWORKS = [
  'NIST CSF',
  'ISO 27001',
  'SOC 2',
  'CIS Controls',
  'PCI DSS',
  'HIPAA',
  'MITRE ATT&CK',
  'Custom',
]
const RISK_LEVELS = ['critical', 'high', 'medium', 'low']
const CATEGORIES = [
  'Access Control',
  'Detection',
  'Prevention',
  'Response',
  'Recovery',
  'Audit',
  'Endpoint Security',
  'Network Security',
  'Application Security',
  'Data Protection',
  'Custom',
]

interface CreateControlTestDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess: () => void
}

function CreateControlTestDialog({ open, onOpenChange, onSuccess }: CreateControlTestDialogProps) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [framework, setFramework] = useState('')
  const [controlId, setControlId] = useState('')
  const [controlName, setControlName] = useState('')
  const [category, setCategory] = useState('')
  const [riskLevel, setRiskLevel] = useState('medium')
  const [testProcedure, setTestProcedure] = useState('')
  const [expectedResult, setExpectedResult] = useState('')

  const { trigger: createControlTest, isMutating } = useCreateControlTest()
  // A missing value is said under its field, both at once, in the person's
  // language (never the browser's own bubble, never a toast).
  const [missing, setMissing] = useState<{ name?: string; framework?: string }>({})
  const formRef = useRef<HTMLFormElement>(null)

  function resetForm() {
    setName('')
    setDescription('')
    setFramework('')
    setControlId('')
    setControlName('')
    setCategory('')
    setRiskLevel('medium')
    setTestProcedure('')
    setExpectedResult('')
    setMissing({})
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const problems = {
      name: name.trim()
        ? undefined
        : t('validation.controlTesting.nameRequired', 'Give the control test a name.'),
      framework: framework
        ? undefined
        : t('validation.controlTesting.frameworkRequired', 'Choose a framework.'),
    }
    if (problems.name || problems.framework) {
      setMissing(problems)
      focusFirstInvalid(formRef.current)
      return
    }
    try {
      await createControlTest({
        name,
        description,
        framework,
        control_id: controlId,
        control_name: controlName,
        category,
        risk_level: riskLevel,
        test_procedure: testProcedure,
        expected_result: expectedResult,
      } as Partial<ControlTest>)
      toast.success(t('validation.controlTesting.created', 'Control test created'))
      await mutate(
        (key: unknown) => typeof key === 'string' && key.startsWith('/api/v1/control-tests'),
        undefined,
        { revalidate: true }
      )
      onSuccess()
      onOpenChange(false)
      resetForm()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('validation.controlTesting.createFailed', 'Could not create control test')
        )
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('validation.controlTesting.addTitle', 'Add control test')}</DialogTitle>
          <DialogDescription>
            {t(
              'validation.controlTesting.addDesc',
              'Create a new control test to track security control effectiveness.'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogForm ref={formRef} noValidate onSubmit={handleSubmit}>
          <DialogBody className="space-y-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="col-span-2 space-y-2">
                <Label htmlFor="ct-name">
                  {t('validation.controlTesting.field.name', 'Name *')}
                </Label>
                <Input
                  id="ct-name"
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value)
                    setMissing((m) => ({ ...m, name: undefined }))
                  }}
                  placeholder={t(
                    'validation.controlTesting.field.namePlaceholder',
                    'e.g. MFA enforcement test'
                  )}
                  aria-required
                  {...fieldErrorProps('ct-name', missing.name).control}
                />
                <FieldError {...fieldErrorProps('ct-name', missing.name).message} />
              </div>

              <div className="space-y-2">
                <Label htmlFor="ct-framework">
                  {t('validation.controlTesting.field.framework', 'Framework *')}
                </Label>
                <Select
                  value={framework}
                  onValueChange={(v) => {
                    setFramework(v)
                    setMissing((m) => ({ ...m, framework: undefined }))
                  }}
                >
                  <SelectTrigger
                    id="ct-framework"
                    className="w-full"
                    aria-required
                    {...fieldErrorProps('ct-framework', missing.framework).control}
                  >
                    <SelectValue
                      placeholder={t(
                        'validation.controlTesting.field.frameworkPlaceholder',
                        'Select framework'
                      )}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {FRAMEWORKS.map((f) => (
                      <SelectItem key={f} value={f}>
                        {f === 'Custom'
                          ? t('validation.controlTesting.framework.custom', 'Custom')
                          : f}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldError {...fieldErrorProps('ct-framework', missing.framework).message} />
              </div>

              <div className="space-y-2">
                <Label htmlFor="ct-risk">
                  {t('validation.controlTesting.field.risk', 'Risk level')}
                </Label>
                <Select value={riskLevel} onValueChange={setRiskLevel}>
                  <SelectTrigger id="ct-risk" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {RISK_LEVELS.map((r) => (
                      <SelectItem key={r} value={r}>
                        {t(`validation.controlTesting.risk.${r}`, r)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="ct-control-id">
                  {t('validation.controlTesting.field.controlId', 'Control ID')}
                </Label>
                <Input
                  id="ct-control-id"
                  value={controlId}
                  onChange={(e) => setControlId(e.target.value)}
                  placeholder={t(
                    'validation.controlTesting.field.controlIdPlaceholder',
                    'e.g. AC-2, T1078'
                  )}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="ct-category">
                  {t('validation.controlTesting.field.category', 'Category')}
                </Label>
                <Select value={category} onValueChange={setCategory}>
                  <SelectTrigger id="ct-category" className="w-full">
                    <SelectValue
                      placeholder={t(
                        'validation.controlTesting.field.categoryPlaceholder',
                        'Select category'
                      )}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {CATEGORIES.map((c) => (
                      <SelectItem key={c} value={c}>
                        {t(`validation.controlTesting.category.${c.replace(/ /g, '_')}`, c)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>

              <div className="col-span-2 space-y-2">
                <Label htmlFor="ct-description">
                  {t('validation.controlTesting.field.description', 'Description')}
                </Label>
                <Textarea
                  id="ct-description"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder={t(
                    'validation.controlTesting.field.descriptionPlaceholder',
                    'What does this control test validate?'
                  )}
                  rows={2}
                />
              </div>

              <div className="col-span-2 space-y-2">
                <Label htmlFor="ct-procedure">
                  {t('validation.controlTesting.field.procedure', 'Test procedure')}
                </Label>
                <Textarea
                  id="ct-procedure"
                  value={testProcedure}
                  onChange={(e) => setTestProcedure(e.target.value)}
                  placeholder={t(
                    'validation.controlTesting.field.procedurePlaceholder',
                    'Step-by-step test procedure…'
                  )}
                  rows={2}
                />
              </div>

              <div className="col-span-2 space-y-2">
                <Label htmlFor="ct-expected">
                  {t('validation.controlTesting.field.expected', 'Expected result')}
                </Label>
                <Input
                  id="ct-expected"
                  value={expectedResult}
                  onChange={(e) => setExpectedResult(e.target.value)}
                  placeholder={t(
                    'validation.controlTesting.field.expectedPlaceholder',
                    'e.g. Alert triggered within 60s'
                  )}
                />
              </div>
            </div>
          </DialogBody>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                onOpenChange(false)
                resetForm()
              }}
            >
              {t('common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isMutating}>
              {isMutating
                ? t('validation.controlTesting.creating', 'Creating…')
                : t('validation.controlTesting.create', 'Create')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

// ─────────────────────────────────────────────────────────
// Skeleton & empty state
// ─────────────────────────────────────────────────────────

function LoadingSkeleton() {
  return (
    <Main>
      <PageStack>
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-4 w-96 max-w-full" />
        <Skeleton className="h-16 rounded-xl" />
        <Skeleton className="h-96 rounded-xl" />
      </PageStack>
    </Main>
  )
}

// ─────────────────────────────────────────────────────────
// Page
// ─────────────────────────────────────────────────────────

type ControlStatusFilter = 'all' | 'pass' | 'fail' | 'untested'
const CONTROL_STATUS_FILTERS: ControlStatusFilter[] = ['all', 'pass', 'fail', 'untested']

export default function ControlTestingPage() {
  const { t } = useTranslation()
  const mitreColumns = useMemo(() => getMitreColumns(t), [t])
  const controlColumns = useMemo(() => getControlColumns(t), [t])
  const [dialogOpen, setDialogOpen] = useState(false)
  const createGate = useRouteGate('POST /api/v1/control-tests')
  // The metric tiles filter the controls list; the value lives in the URL so a view can be linked.
  const [statusParam, setStatusParam] = useUrlFilter('status', 'all')
  const statusFilter: ControlStatusFilter = CONTROL_STATUS_FILTERS.includes(
    statusParam as ControlStatusFilter
  )
    ? (statusParam as ControlStatusFilter)
    : 'all'

  const {
    data: testsData,
    isLoading: testsLoading,
    error: testsError,
    mutate: reloadTests,
  } = useControlTests()
  const { data: statsData, isLoading: statsLoading } = useControlTestStats()
  // The MITRE coverage panel is derived from the (Phase-3 gated) attack_simulation
  // module. When it's disabled the /simulations fetch 403s — skip it and hide the
  // panel. Fail-open on OSS (no modules reported).
  const simulationEnabled = useModuleEnabled('attack_simulation')
  const { data: simulationsData } = useSimulations({ enabled: simulationEnabled })

  const isLoading = testsLoading || statsLoading

  // Derive summary stats from test list
  const summaryStats = useMemo(() => {
    return summarizeControlTests(testsData?.data ?? [])
  }, [testsData])

  // Derive MITRE coverage from simulations
  const mitreCoverage = useMemo((): MitreCoverage[] => {
    const sims = simulationsData?.data ?? []
    const byTechnique = new Map<string, MitreCoverage>()
    for (const sim of sims) {
      if (!sim.mitre_technique_id) continue
      const existing = byTechnique.get(sim.mitre_technique_id)
      if (existing) {
        const n = existing.simulationCount
        existing.detectionRate =
          (existing.detectionRate * n + clampRate(sim.detection_rate)) / (n + 1)
        existing.preventionRate =
          (existing.preventionRate * n + clampRate(sim.prevention_rate)) / (n + 1)
        existing.simulationCount += 1
      } else {
        byTechnique.set(sim.mitre_technique_id, {
          techniqueId: sim.mitre_technique_id,
          techniqueName: sim.mitre_technique_name,
          tactic: sim.mitre_tactic,
          detectionRate: clampRate(sim.detection_rate),
          preventionRate: clampRate(sim.prevention_rate),
          simulationCount: 1,
        })
      }
    }
    return Array.from(byTechnique.values()).sort((a, b) => b.detectionRate - a.detectionRate)
  }, [simulationsData])

  if (isLoading) return <LoadingSkeleton />

  const controlTests = testsData?.data ?? []
  const visibleTests =
    statusFilter === 'all' ? controlTests : controlTests.filter((c) => c.status === statusFilter)
  const frameworkStats = statsData ?? []
  const toggleStatus = (next: ControlStatusFilter) =>
    setStatusParam(statusFilter === next ? 'all' : next)

  const metrics: MetricStripItem[] = [
    {
      key: 'controls',
      label: t('validation.controlTesting.stat.controls', 'Controls'),
      value: summaryStats.total,
      onClick: () => setStatusParam('all'),
      active: statusFilter === 'all',
      isDefault: true,
    },
    {
      key: 'passed',
      label: t('validation.controlTesting.stat.passed', 'Passed'),
      value: summaryStats.passed,
      onClick: () => toggleStatus('pass'),
      active: statusFilter === 'pass',
    },
    {
      key: 'failed',
      label: t('validation.controlTesting.stat.failed', 'Failed'),
      value: summaryStats.failed,
      tone: 'danger',
      onClick: () => toggleStatus('fail'),
      active: statusFilter === 'fail',
    },
    {
      key: 'untested',
      label: t('validation.controlTesting.stat.untested', 'Untested'),
      value: summaryStats.untested,
      onClick: () => toggleStatus('untested'),
      active: statusFilter === 'untested',
    },
  ]

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('validation.controlTesting.title', 'Control testing')}
          description={t(
            'validation.controlTesting.description',
            'Track whether your security controls pass their tests, framework by framework.'
          )}
        >
          {/* Off, with the reason, for a person who may not add one: the form
              must not be filled and then refused. */}
          <GatedButton
            allowed={createGate.allowed}
            reason={createGate.reason}
            iconOnlyBelow="sm"
            size="sm"
            onClick={() => setDialogOpen(true)}
          >
            <Plus className="h-4 w-4 sm:me-2" />
            <span className="sr-only sm:not-sr-only">
              {t('validation.controlTesting.add', 'Add control test')}
            </span>
          </GatedButton>
        </PageHeader>

        <MetricStrip
          items={metrics}
          listFirst
          error={
            testsError ? t('common.metricsFailed', 'Could not read these numbers.') : undefined
          }
        />

        {/* Validation coverage KPI: how much exposure has been re-checked. */}
        <ValidationCoverageCard />

        {frameworkStats.length > 0 && (
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {frameworkStats.map((fw) => (
              <FrameworkCard key={fw.framework} stats={fw} />
            ))}
          </div>
        )}

        {/* MITRE ATT&CK coverage from simulations — only when attack_simulation is enabled */}
        {simulationEnabled && mitreCoverage.length > 0 && (
          <section className="space-y-3">
            <div>
              <h2 className="text-section">
                {t('validation.controlTesting.mitreTitle', 'MITRE ATT&CK coverage')}
              </h2>
              <p className="text-sm text-muted-foreground">
                {t(
                  'validation.controlTesting.mitreDesc',
                  'Detection and prevention rates per technique, from simulations.'
                )}
              </p>
            </div>
            <DataTable
              columns={mitreColumns}
              data={mitreCoverage}
              searchPlaceholder={t(
                'validation.controlTesting.searchTechniques',
                'Search techniques…'
              )}
            />
            <CappedNotice
              loaded={simulationsData?.data.length ?? 0}
              total={simulationsData?.total ?? 0}
            />
          </section>
        )}

        <section className="space-y-3">
          <h2 className="text-section">
            {t('validation.controlTesting.controlsTitle', 'Security controls')}
          </h2>
          {controlTests.length === 0 && !testsError ? (
            <EmptyState
              icon={ShieldCheck}
              title={t('validation.controlTesting.emptyTitle', 'No control tests yet')}
              description={t(
                'validation.controlTesting.emptyDesc',
                'Add control tests to track security control effectiveness across frameworks.'
              )}
            />
          ) : (
            <DataTable
              columns={controlColumns}
              data={visibleTests}
              error={testsError}
              onRetry={() => void reloadTests()}
              errorTitle={t('validation.controlTesting.errorTitle', 'control tests')}
              searchPlaceholder={t('validation.controlTesting.searchControls', 'Search controls…')}
            />
          )}
          <CappedNotice loaded={controlTests.length} total={testsData?.total ?? 0} />
        </section>

        <CreateControlTestDialog
          open={dialogOpen}
          onOpenChange={setDialogOpen}
          onSuccess={reloadTests}
        />
      </PageStack>
    </Main>
  )
}
