'use client'

import { clampRate, formatRate } from '@/lib/format-metric'
import { useCallback, useMemo, useState } from 'react'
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
  StackedCell,
  EmptyState,
} from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { Swords, Play } from 'lucide-react'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlFilter } from '@/hooks/use-url-param'
import { formatDateSafe } from '@/lib/format-date'
import {
  useSimulation,
  useSimulations,
  useRunSimulation,
  type Simulation,
} from '@/features/simulation/api/use-simulation-api'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { SimulationResultBadge } from '@/features/simulation/components/result-badge'
import { SimulationRunsSheet } from '@/features/simulation/components/simulation-runs-sheet'

function StatusBadge({ status }: { status: string }) {
  const { t } = useTranslation()
  const value = status || 'draft'
  return (
    <Badge variant={status === 'active' ? 'outline' : 'secondary'} className="capitalize">
      {t(`validation.simulation.status.${value}`, value)}
    </Badge>
  )
}

function LoadingSkeleton() {
  return (
    <Main>
      <PageStack>
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-4 w-96 max-w-full" />
        <Skeleton className="h-16 rounded-xl" />
        <Skeleton className="h-96 rounded-xl" />
      </PageStack>
    </Main>
  )
}

type SimulationView = 'all' | 'active' | 'caught' | 'bypassed'
const SIMULATION_VIEWS: SimulationView[] = ['all', 'active', 'caught', 'bypassed']

function matchesView(sim: Simulation, view: SimulationView): boolean {
  switch (view) {
    case 'active':
      return sim.status === 'active'
    case 'caught':
      return sim.last_result === 'detected' || sim.last_result === 'prevented'
    case 'bypassed':
      return sim.last_result === 'bypassed'
    default:
      return true
  }
}

/**
 * Whether a run ever saw a control detect something. A run that sent nothing,
 * and a check of whether the target can be reached, say nothing about it: 0%
 * would read as "your controls missed everything".
 */
function detectionMeasured(sim: Simulation): boolean {
  return sim.last_result === 'detected' || sim.detection_rate > 0
}

export default function AttackSimulationPage() {
  const { t } = useTranslation()
  const { data, isLoading, error, mutate } = useSimulations()
  const { trigger: runSimulation } = useRunSimulation()
  // The metric tiles filter the list; the value lives in the URL so a view can be linked.
  const [viewParam, setView] = useUrlFilter('show', 'all')
  const view: SimulationView = SIMULATION_VIEWS.includes(viewParam as SimulationView)
    ? (viewParam as SimulationView)
    : 'all'
  const [runTarget, setRunTarget] = useState<Simulation | null>(null)
  // Whether this run would send something is asked when the dialog opens; until
  // that is known (or when it cannot be read) the dialog warns of traffic.
  const { data: runDetail, isValidating: checkingRun } = useSimulation(runTarget?.id ?? '')
  const sendsNothing = runDetail?.id === runTarget?.id && runDetail?.sends_traffic === false
  // The run history opens over the list (one screen, one job).
  const [historyOf, setHistoryOf] = useState<Simulation | null>(null)

  const handleRun = useCallback(
    async (simId: string) => {
      setRunTarget(null)
      try {
        const result = await runSimulation(simId)
        if (result?.status === 'running') {
          toast.success(
            t('validation.simulation.sent', 'Check sent. Its result appears in the run history.')
          )
          mutate()
          return
        }
        toast.success(
          t('validation.simulation.ranDone', 'Simulation completed: {result}', {
            result: result?.result
              ? t(`validation.simulation.result.${result.result}`, result.result)
              : t('validation.simulation.ranDoneFallback', 'done'),
          })
        )
        mutate()
      } catch {
        toast.error(t('validation.simulation.runFailed', 'Could not run simulation'))
      }
    },
    [runSimulation, mutate, t]
  )

  const stats = useMemo(() => {
    const sims = data?.data ?? []
    const total = sims.length
    const completed = sims.filter(
      (s) => s.last_result === 'detected' || s.last_result === 'prevented'
    ).length
    const failed = sims.filter((s) => s.last_result === 'bypassed').length
    const active = sims.filter((s) => s.status === 'active').length

    return { total, completed, failed, active }
  }, [data])

  const columns = useMemo<ColumnDef<Simulation>[]>(
    () => [
      {
        accessorKey: 'name',
        meta: { kind: 'name' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.technique', 'Technique')}
          />
        ),
        cell: ({ row }) => {
          const sim = row.original
          return (
            <StackedCell
              primary={sim.name}
              secondary={
                <>
                  {sim.mitre_technique_id && `${sim.mitre_technique_id} — `}
                  {sim.mitre_technique_name || sim.simulation_type}
                </>
              }
            />
          )
        },
      },
      {
        accessorKey: 'mitre_tactic',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.tactic', 'Tactic')}
          />
        ),
        cell: ({ row }) => (
          <Badge variant="outline" className="text-xs">
            {row.original.mitre_tactic || row.original.simulation_type}
          </Badge>
        ),
      },
      {
        accessorKey: 'last_run_at',
        meta: { kind: 'date' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.lastRun', 'Last run')}
          />
        ),
        cell: ({ row }) => (
          <span className="text-muted-foreground text-sm">
            {row.original.last_run_at
              ? formatDateSafe(row.original.last_run_at)
              : t('validation.simulation.never', 'Never')}
          </span>
        ),
      },
      {
        accessorKey: 'detection_rate',
        meta: { kind: 'number' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.detectionRate', 'Detection rate')}
          />
        ),
        cell: ({ row }) =>
          !row.original.last_result ? (
            <EmptyCell title={t('validation.simulation.neverRun', 'Never run')} />
          ) : !detectionMeasured(row.original) ? (
            <EmptyCell title={t('validation.simulation.notMeasured', 'Not measured')} />
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Progress value={clampRate(row.original.detection_rate) * 100} className="h-2 w-16" />
              <span className="text-sm tabular-nums">
                {formatRate(row.original.detection_rate)}
              </span>
            </div>
          ),
      },
      {
        accessorKey: 'last_result',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.result', 'Result')}
          />
        ),
        cell: ({ row }) => <SimulationResultBadge result={row.original.last_result} />,
      },
      {
        accessorKey: 'status',
        meta: { kind: 'status' },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('validation.simulation.col.status', 'Status')}
          />
        ),
        cell: ({ row }) => <StatusBadge status={row.original.status} />,
      },
      {
        id: 'actions',
        // Labelled buttons: as wide as they need (the 48 px actions column cut them).
        meta: { kind: 'decisions' },
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => {
          const runnable = row.original.status === 'active'
          const run = (
            <Button
              variant="ghost"
              size="sm"
              className="h-7 gap-1"
              disabled={!runnable}
              onClick={(e) => {
                e.stopPropagation()
                setRunTarget(row.original)
              }}
            >
              <Play className="h-3.5 w-3.5" />
              {t('validation.simulation.run', 'Run')}
            </Button>
          )
          if (runnable) return run
          // A disabled button takes no pointer or focus events: the reason
          // sits on a focusable wrapper, for hover and for the keyboard.
          const reason = t(
            'validation.simulation.runNeedsActive',
            'Only an active simulation can be run. This one is: {status}.',
            {
              status: t(
                `validation.simulation.status.${row.original.status || 'draft'}`,
                row.original.status || 'draft'
              ),
            }
          )
          return (
            <Tooltip>
              <TooltipTrigger asChild>
                <span
                  tabIndex={0}
                  className="inline-flex"
                  aria-label={`${t('validation.simulation.run', 'Run')}: ${reason}`}
                >
                  {run}
                </span>
              </TooltipTrigger>
              <TooltipContent side="left">{reason}</TooltipContent>
            </Tooltip>
          )
        },
      },
    ],
    [t]
  )

  if (isLoading) return <LoadingSkeleton />

  const simulations = data?.data ?? []

  const visible = simulations.filter((sim) => matchesView(sim, view))
  const toggle = (next: SimulationView) => setView(view === next ? 'all' : next)

  const metrics: MetricStripItem[] = [
    {
      key: 'total',
      label: t('validation.simulation.metric.total', 'Simulations'),
      value: stats.total,
      onClick: () => setView('all'),
      active: view === 'all',
      isDefault: true,
    },
    {
      key: 'active',
      label: t('validation.simulation.metric.active', 'Active'),
      value: stats.active,
      onClick: () => toggle('active'),
      active: view === 'active',
    },
    {
      key: 'caught',
      label: t('validation.simulation.metric.caught', 'Detected or prevented'),
      value: stats.completed,
      onClick: () => toggle('caught'),
      active: view === 'caught',
    },
    {
      key: 'bypassed',
      label: t('validation.simulation.metric.bypassed', 'Bypassed'),
      value: stats.failed,
      tone: 'danger',
      onClick: () => toggle('bypassed'),
      active: view === 'bypassed',
    },
  ]

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('validation.simulation.title', 'Attack simulation')}
          description={t(
            'validation.simulation.description',
            'Run MITRE ATT&CK-mapped attack techniques to check that your controls catch them.'
          )}
        />

        <ConfirmDialog
          open={runTarget !== null}
          onOpenChange={(open) => {
            if (!open) setRunTarget(null)
          }}
          title={t('validation.simulation.confirmTitle', 'Run the simulation "{name}" now?', {
            name: runTarget?.name ?? '',
          })}
          desc={
            sendsNothing
              ? t(
                  'validation.simulation.confirmDescExpected',
                  'This works out what your controls should do. Nothing is sent.'
                )
              : t(
                  'validation.simulation.confirmDesc',
                  'This sends live safe-check traffic that imitates the technique to your environment now. Your security controls may raise alerts. The result is recorded on the simulation.'
                )
          }
          disabled={checkingRun}
          confirmText={t('validation.simulation.confirmButton', 'Run simulation')}
          handleConfirm={async () => {
            if (runTarget) await handleRun(runTarget.id)
          }}
        />

        <MetricStrip
          items={metrics}
          listFirst
          error={error ? t('common.metricsFailed', 'Could not read these numbers.') : undefined}
        />

        {simulations.length === 0 && !error ? (
          <EmptyState
            icon={Swords}
            title={t('validation.simulation.emptyTitle', 'No simulations yet')}
            description={t(
              'validation.simulation.emptyDesc',
              'Simulations appear here once they are created for this tenant.'
            )}
          />
        ) : (
          <DataTable
            columns={columns}
            data={visible}
            error={error}
            onRetry={() => void mutate()}
            errorTitle={t('validation.simulation.errorTitle', 'simulations')}
            searchPlaceholder={t('validation.simulation.searchPlaceholder', 'Search simulations…')}
            emptyMessage={t('validation.simulation.noMatch', 'No simulations match')}
            emptyDescription={t('validation.simulation.noMatchDesc', 'Try a different search.')}
            onRowClick={setHistoryOf}
          />
        )}
        <CappedNotice loaded={simulations.length} total={data?.total ?? 0} />
        <SimulationRunsSheet simulation={historyOf} onClose={() => setHistoryOf(null)} />
      </PageStack>
    </Main>
  )
}
