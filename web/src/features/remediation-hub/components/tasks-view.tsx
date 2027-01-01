'use client'

/**
 * Remediation tasks as a table or a board. Saved views (all open, mine, due
 * soon, verifying, closed) are presets of the server filters; the table pages
 * on the server. On the board only the states a person sets move by drag
 * (put on hold, resume); every other state follows the findings. The board
 * draws the columns the view can hold and says when it shows only the first
 * tasks; a phone always gets the list.
 */

import { nameOrUntitled } from '@/lib/display-name'
import { ListCount } from '@/features/shared/components/list-title-row'
import { PageLead } from '@/features/shared/components/page-lead'
import { useCallback, useMemo, useState } from 'react'
import { useRouter, useSearchParams } from 'next/navigation'
import type { ColumnDef } from '@tanstack/react-table'
import {
  DndContext,
  type DragEndEvent,
  PointerSensor,
  KeyboardSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from '@dnd-kit/core'
import { ArrowUpDown, ClipboardList, LayoutGrid, SquareCode, Table2 } from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import { useOpenForm } from '@/hooks/use-open-form'
import { useIsMobile } from '@/hooks/use-mobile'
import { isContextId } from '@/lib/context-link'
import { useRemediationCampaign } from '@/features/remediation/api/use-remediation-campaigns'
import {
  ContextFilterChips,
  type ContextFilterChip,
} from '@/features/shared/components/context-filter-chips'
import { FromLink, useContextName } from '@/features/shared/components/from-link'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { ToolbarSelect } from '@/features/shared/components/toolbar-select'
import {
  DataTable,
  FilterSelect,
  ListToolbar,
  PageStack,
  ToolbarAction,
  ViewSwitcher,
} from '@/features/shared'
import { EmptyState } from '@/features/shared/components/empty-state'
import { ErrorState } from '@/features/shared/components/error-state'
import { MetaLine } from '@/features/shared/components/text-layout'
import { cn } from '@/lib/utils'
import type { RemediationTask, TaskState } from '../api/types'
import {
  type TaskListFilters,
  hubApi,
  useRevalidateHub,
  useTasks,
} from '../api/use-remediation-hub'
import { useOwnerNames } from '../api/use-owner-names'
import { taskAssignees, useAssigneeLabel } from '../lib/assignee'
import { CreateTaskFromQueryDialog } from './create-task-from-query-dialog'
import { apiMessage } from './suggestions-inbox'
import { DeadlinePill, TaskPlace, TaskProgressCell, TaskStatePill, TaskSubline } from './task-bits'
import { TaskSheet } from './task-sheet'
import { VIEW_FILTERS, type TaskView } from './task-views'
import { useSearchQuery } from '@/hooks/use-search-query'
import { opensSheet, useSheetListNav, useSheetParam } from '@/hooks/use-sheet-param'

export type { TaskView }

const TASK_SORTS = ['deadline', 'risk', 'updated', 'created'] as const
type TaskSort = (typeof TASK_SORTS)[number]

const BOARD_COLUMNS: TaskState[] = ['open', 'in_progress', 'verifying', 'on_hold', 'done']

export function TasksView({ defaultView = 'open' }: { defaultView?: TaskView }) {
  const { t } = useTranslation()
  const router = useRouter()
  const params = useSearchParams()
  const { hasPermission } = usePermissions()
  const canWrite = hasPermission(Permission.RemediationWrite)
  // Creating a task from a query runs the query: findings read too.
  const canQueryCreate = canWrite && hasPermission(Permission.FindingsRead)
  const [queryOpen, setQueryOpen] = useState(false)
  const openTaskForm = useCallback(() => setQueryOpen(true), [])
  useOpenForm('task', canQueryCreate, openTaskForm)
  // A card dropped on On hold or back to work waits here for a confirmation.
  const [pendingHold, setPendingHold] = useState<{
    task: RemediationTask
    hold: boolean
  } | null>(null)
  const owners = useOwnerNames()
  const assigneeLabel = useAssigneeLabel()
  const revalidate = useRevalidateHub()
  const view = (params.get('view') as TaskView) || defaultView
  const isMobile = useIsMobile()
  const layout = !isMobile && params.get('layout') === 'board' ? 'board' : 'table'
  // Deep links narrow the list by finding or campaign (`?finding_id=`,
  // `?campaign_id=`, the API's own filter names) and may carry a search and
  // an order. Only UUIDs reach the API; the server applies tenant and scope.
  const findingParam = params.get('finding_id')
  const findingId = isContextId(findingParam) ? findingParam : undefined
  const campaignParam = params.get('campaign_id')
  const campaignId = isContextId(campaignParam) ? campaignParam : undefined
  const [search, setSearch] = useState(() => params.get('search') ?? '')
  const searchTerm = useSearchQuery(search).term
  const sortParam = params.get('sort')
  const sort: TaskListFilters['sort'] = TASK_SORTS.includes(sortParam as TaskSort)
    ? (sortParam as TaskSort)
    : 'deadline'
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 25 })
  const filters: TaskListFilters = {
    ...(VIEW_FILTERS[view] ?? VIEW_FILTERS.open),
    search: searchTerm,
    sort,
    findingId,
    campaignId,
    page: layout === 'board' ? 1 : pagination.pageIndex + 1,
    perPage: layout === 'board' ? 100 : pagination.pageSize,
  }
  const { data, error, isLoading, mutate } = useTasks(filters)
  const tasks = useMemo(() => data?.data ?? [], [data])
  // A row opens the task's quick view (?task=<id>); the full page stays a link.
  const sheet = useSheetParam('task')
  const taskIds = useMemo(() => tasks.map((x) => x.id), [tasks])
  useSheetListNav({ ids: taskIds, currentId: sheet.id, onMove: sheet.move })
  const openSheet = sheet.open

  const setParam = useCallback(
    (key: string, value: string) => {
      const next = new URLSearchParams(params.toString())
      next.set(key, value)
      router.replace(`?${next.toString()}`)
      setPagination((p) => ({ ...p, pageIndex: 0 }))
    },
    [params, router]
  )

  const ownerOf = useCallback(
    (task: RemediationTask) => assigneeLabel(taskAssignees(task), owners),
    [owners, assigneeLabel]
  )

  // Board order: the task, who owns it, where it stands, how far it got, the
  // risk it removes, then the deadline. Widths come from the column kinds.
  const columns = useMemo<ColumnDef<RemediationTask>[]>(
    () => [
      {
        accessorKey: 'title',
        header: t('remediationHub.tasks.columns.task'),
        meta: { kind: 'name', label: t('remediationHub.tasks.columns.task') },
        cell: ({ row }) => (
          <div className="min-w-0">
            <Link
              href={`/remediation/tasks/${row.original.id}`}
              onClick={(e) => opensSheet(e, () => openSheet(row.original.id))}
              className="block truncate font-medium hover:underline"
              title={nameOrUntitled(row.original.title, t)}
            >
              {nameOrUntitled(row.original.title, t)}
            </Link>
            <TaskSubline task={row.original} />
          </div>
        ),
      },
      {
        id: 'owner',
        header: t('remediationHub.tasks.columns.owner'),
        meta: {
          kind: 'owner',
          label: t('remediationHub.tasks.columns.owner'),
          dropOrder: 3,
        },
        cell: ({ row }) => (
          <span className="block truncate text-sm" title={ownerOf(row.original)}>
            {ownerOf(row.original)}
          </span>
        ),
      },
      {
        accessorKey: 'state',
        header: t('remediationHub.tasks.columns.state'),
        meta: { kind: 'status', label: t('remediationHub.tasks.columns.state') },
        cell: ({ row }) => <TaskStatePill state={row.original.state} />,
      },
      {
        id: 'progress',
        header: t('remediationHub.tasks.columns.progress'),
        meta: {
          kind: 'text',
          label: t('remediationHub.tasks.columns.progress'),
          dropOrder: 1,
        },
        cell: ({ row }) => <TaskProgressCell task={row.original} />,
      },
      {
        id: 'risk',
        header: t('remediationHub.tasks.columns.risk'),
        meta: {
          kind: 'number',
          label: t('remediationHub.tasks.columns.risk'),
          headerHint: t('remediationHub.risk.explain'),
          dropOrder: 2,
        },
        cell: ({ row }) => (
          <span className="text-sm tabular-nums">{row.original.counts.risk_points}</span>
        ),
      },
      {
        accessorKey: 'deadline',
        header: t('remediationHub.tasks.columns.deadline'),
        meta: { kind: 'due', label: t('remediationHub.tasks.columns.deadline') },
        cell: ({ row }) => <DeadlinePill task={row.original} />,
      },
    ],
    [openSheet, ownerOf, t]
  )

  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor)
  )
  const onDragEnd = useCallback(
    async (e: DragEndEvent) => {
      const task = tasks.find((x) => x.id === e.active.id)
      const to = e.over?.id as TaskState | undefined
      if (!task || !to || to === task.state) return
      // Only the person-set state moves: put on hold, or resume from hold.
      const hold =
        to === 'on_hold'
          ? true
          : task.state === 'on_hold' && (to === 'open' || to === 'in_progress')
            ? false
            : undefined
      if (hold === undefined) {
        toast.info(t('remediationHub.tasks.derivedOnly'))
        return
      }
      setPendingHold({ task, hold })
    },
    [t, tasks]
  )

  const applyHold = useCallback(async () => {
    if (!pendingHold) return
    const { task, hold } = pendingHold
    try {
      await hubApi.updateTask(task.id, { version: task.version, hold })
      toast.success(hold ? t('remediationHub.toast.held') : t('remediationHub.toast.resumed'))
      setPendingHold(null)
      await Promise.all([mutate(), revalidate()])
    } catch (err) {
      setPendingHold(null)
      toast.error(apiMessage(err, t('remediationHub.toast.failed')))
    }
  }, [mutate, revalidate, pendingHold, t])

  // A column the view cannot hold would always read 0.
  const viewStates = (VIEW_FILTERS[view] ?? VIEW_FILTERS.open).states
  const boardColumns = BOARD_COLUMNS.filter(
    (col) =>
      !viewStates ||
      viewStates.includes(col) ||
      (col === 'done' && viewStates.includes('closed_unverified'))
  )

  const viewLabels: TaskView[] = ['open', 'mine', 'verifying', 'on_hold', 'closed', 'all']

  const dropParam = useCallback(
    (key: string) => {
      const next = new URLSearchParams(params.toString())
      next.delete(key)
      router.replace(`?${next.toString()}`)
      setPagination((p) => ({ ...p, pageIndex: 0 }))
    },
    [params, router]
  )
  const filtered = searchTerm !== '' || view !== defaultView || !!findingId || !!campaignId
  const clearFilters = useCallback(() => {
    setSearch('')
    const next = new URLSearchParams(params.toString())
    for (const k of ['finding_id', 'campaign_id', 'search']) next.delete(k)
    next.set('view', defaultView)
    router.replace(`?${next.toString()}`)
    setPagination((p) => ({ ...p, pageIndex: 0 }))
  }, [defaultView, params, router])
  const findingName = useContextName(findingId ? { kind: 'finding', id: findingId } : null)
  const { data: campaign, isLoading: campaignLoading } = useRemediationCampaign(campaignId)
  const contextChips: ContextFilterChip[] = [
    ...(findingId
      ? [
          {
            param: 'finding_id',
            kind: t('remediationHub.tasks.chip.finding'),
            label: findingName.name ?? t('remediationHub.tasks.chip.unknownFinding'),
            loading: findingName.loading,
            fixedWidth: true,
          },
        ]
      : []),
    ...(campaignId
      ? [
          {
            param: 'campaign_id',
            kind: t('remediationHub.tasks.chip.campaign'),
            label: campaign?.name ?? t('remediationHub.tasks.chip.unknownCampaign'),
            loading: campaignLoading,
            fixedWidth: true,
          },
        ]
      : []),
  ]
  const chipsRow =
    contextChips.length > 0 ? (
      <ContextFilterChips chips={contextChips} onRemove={dropParam} />
    ) : undefined

  // One toolbar for both layouts: which tasks (a filter token, not a second
  // row of tabs under the section tabs) and the search; then sort, the
  // table/board switch and the create action at the end.
  const toolbarSearch = {
    value: search,
    onChange: (v: string) => {
      setSearch(v)
      setPagination((p) => ({ ...p, pageIndex: 0 }))
    },
    placeholder: t('remediationHub.tasks.search'),
  }
  // The order is a token of the start group: on a phone it moves into the
  // Filters sheet with the Show filter, so the list comes first.
  const toolbarStart = (
    <>
      <FilterSelect<TaskView>
        label={t('remediationHub.tasks.showLabel', 'Show')}
        value={view}
        clearable={false}
        foldLabel
        options={viewLabels.map((v) => ({
          value: v,
          label: t(`remediationHub.tasks.view.${v}`),
        }))}
        onChange={(v) => setParam('view', v || defaultView)}
      />
      <ToolbarSelect
        icon={ArrowUpDown}
        label={t('remediationHub.tasks.sortByLabel', 'Sort by')}
        value={sort ?? 'deadline'}
        options={TASK_SORTS.map((s) => ({
          value: s,
          label: t(`remediationHub.tasks.sortBy.${s}`),
        }))}
        onValueChange={(v) => setParam('sort', v)}
      />
    </>
  )
  const toolbarEnd = (
    <>
      {!isMobile && (
        <ViewSwitcher
          options={[
            { value: 'table', label: t('remediationHub.tasks.table'), icon: Table2 },
            { value: 'board', label: t('remediationHub.tasks.board'), icon: LayoutGrid },
          ]}
          value={layout === 'board' ? 'board' : 'table'}
          onChange={(v) => setParam('layout', v)}
        />
      )}
      {canQueryCreate && (
        <ToolbarAction
          icon={SquareCode}
          label={t('remediationQuery.create.entry')}
          onClick={() => setQueryOpen(true)}
        />
      )}
    </>
  )
  const nothingYet = (
    <EmptyState
      icon={ClipboardList}
      title={t('remediationHub.tasks.emptyTitle')}
      description={t('remediationHub.tasks.emptyDescription')}
      action={
        <Button asChild variant="outline">
          <Link href="/remediation/suggestions">{t('remediationHub.tasks.reviewSuggestions')}</Link>
        </Button>
      }
      card
    />
  )

  return (
    <PageStack>
      {canQueryCreate && <CreateTaskFromQueryDialog open={queryOpen} onOpenChange={setQueryOpen} />}
      <PageLead
        title={t('nav.item.tasks', 'Tasks')}
        count={
          <ListCount
            failed={error && !data && 'said-below'}
            total={data?.total ?? 0}
            loading={isLoading && !data}
          />
        }
        help={t('remediationHub.tasks.description')}
      />
      <FromLink />

      {layout === 'table' ? (
        <DataTable
          columns={columns}
          data={tasks}
          search={toolbarSearch}
          toolbarStart={toolbarStart}
          toolbarEnd={toolbarEnd}
          toolbarBelow={chipsRow}
          isLoading={isLoading}
          error={error && !data ? error : undefined}
          errorTitle={t('remediationHub.tasks.loadError')}
          onRetry={() => void mutate()}
          isFiltered={filtered}
          onClearFilters={clearFilters}
          emptyState={{
            nothingYet,
            noMatch: {
              title: t('remediationHub.tasks.noMatchTitle'),
              hint: t('remediationHub.tasks.noMatchHint'),
            },
          }}
          manualPagination
          rowCount={data?.total ?? 0}
          pageCount={data ? Math.max(1, Math.ceil(data.total / pagination.pageSize)) : 1}
          pagination={pagination}
          onPaginationChange={setPagination}
          getRowId={(r) => r.id}
          onRowClick={(r) => sheet.open(r.id)}
          paginationNoun={t('remediationHub.tasks.noun')}
          mobileRow={(r) => (
            <TaskPhoneCard task={r} owner={ownerOf(r)} onOpen={() => openSheet(r.id)} />
          )}
        />
      ) : (
        <>
          <ListToolbar search={toolbarSearch} start={toolbarStart} end={toolbarEnd} />
          {chipsRow}
          {data && data.total > tasks.length && (
            <p className="text-muted-foreground text-sm">
              {t('remediationHub.tasks.boardTop', undefined, {
                shown: tasks.length,
                total: data.total,
              })}
            </p>
          )}
          {error && !data ? (
            <ErrorState
              title={t('remediationHub.tasks.loadError')}
              error={error}
              onRetry={() => void mutate()}
            />
          ) : !isLoading && tasks.length === 0 && !filtered ? (
            nothingYet
          ) : (
            <DndContext sensors={sensors} onDragEnd={(e) => void onDragEnd(e)}>
              <div className="grid gap-3 md:grid-cols-3 xl:grid-cols-5" data-testid="task-board">
                {boardColumns.map((col) => (
                  <BoardColumn
                    key={col}
                    state={col}
                    tasks={tasks.filter((x) =>
                      col === 'done'
                        ? x.state === 'done' || x.state === 'closed_unverified'
                        : x.state === col
                    )}
                    ownerOf={ownerOf}
                    canDrag={canWrite}
                  />
                ))}
              </div>
            </DndContext>
          )}
        </>
      )}
      <TaskSheet
        taskId={sheet.id}
        onClose={sheet.close}
        position={
          sheet.id && taskIds.includes(sheet.id)
            ? {
                index: taskIds.indexOf(sheet.id) + 1 + pagination.pageIndex * pagination.pageSize,
                total: data?.total ?? tasks.length,
                prevId: taskIds[taskIds.indexOf(sheet.id) - 1],
                nextId: taskIds[taskIds.indexOf(sheet.id) + 1],
                onGo: sheet.move,
              }
            : undefined
        }
      />
      <ConfirmDialog
        open={pendingHold !== null}
        onOpenChange={(open) => {
          if (!open) setPendingHold(null)
        }}
        title={
          pendingHold?.hold
            ? t('remediationHub.tasks.holdTitle', 'Put "{title}" on hold?', {
                title: pendingHold.task.title,
              })
            : t('remediationHub.tasks.resumeTitle', 'Resume "{title}"?', {
                title: pendingHold?.task.title ?? '',
              })
        }
        desc={
          pendingHold?.hold
            ? t(
                'remediationHub.tasks.holdDesc',
                'The task shows as On hold until someone resumes it. Its findings stay in it.'
              )
            : t(
                'remediationHub.tasks.resumeDesc',
                'The task leaves On hold and its state follows its findings again.'
              )
        }
        confirmText={
          pendingHold?.hold
            ? t('remediationHub.tasks.holdButton', 'Put task on hold')
            : t('remediationHub.tasks.resumeButton', 'Resume task')
        }
        handleConfirm={applyHold}
      />
    </PageStack>
  )
}

function BoardColumn({
  state,
  tasks,
  ownerOf,
  canDrag,
}: {
  state: TaskState
  tasks: RemediationTask[]
  ownerOf: (t: RemediationTask) => string
  canDrag: boolean
}) {
  const { t } = useTranslation()
  const { setNodeRef, isOver } = useDroppable({ id: state })
  return (
    <section
      ref={setNodeRef}
      aria-label={t(`remediationHub.state.${state}`)}
      className={cn('bg-muted/40 min-h-40 rounded-lg p-2', isOver && 'ring-primary/50 ring-2')}
    >
      <h3 className="mb-2 flex items-center justify-between px-1 text-sm font-medium">
        {t(`remediationHub.state.${state}`)}
        <span className="text-muted-foreground text-xs">{tasks.length}</span>
      </h3>
      <div className="space-y-2">
        {tasks.map((task) => (
          <DraggableTask key={task.id} task={task} owner={ownerOf(task)} disabled={!canDrag} />
        ))}
      </div>
    </section>
  )
}

function DraggableTask({
  task,
  owner,
  disabled,
}: {
  task: RemediationTask
  owner: string
  disabled: boolean
}) {
  const { attributes, listeners, setNodeRef, transform, isDragging } = useDraggable({
    id: task.id,
    disabled,
  })
  const style = transform
    ? { transform: `translate3d(${transform.x}px, ${transform.y}px, 0)` }
    : undefined
  return (
    <div
      ref={setNodeRef}
      style={style}
      {...listeners}
      {...attributes}
      className={cn(isDragging && 'opacity-60')}
    >
      <TaskCard task={task} owner={owner} />
    </div>
  )
}

export function TaskCard({
  task,
  owner,
  className,
}: {
  task: RemediationTask
  owner: string
  className?: string
}) {
  const { t } = useTranslation()
  return (
    <div className={cn('bg-card rounded-md border p-3 text-sm', className)}>
      <Link href={`/remediation/tasks/${task.id}`} className="font-medium hover:underline">
        {nameOrUntitled(task.title, t)}
      </Link>
      <TaskPlace place={task.place} className="mt-1" />
      <div className="text-muted-foreground mt-1 truncate text-xs">{owner}</div>
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <TaskStatePill state={task.state} />
        <DeadlinePill task={task} />
      </div>
      <TaskProgressCell task={task} className="mt-2" />
    </div>
  )
}

/**
 * A task on a phone (board M-Remediation):
 *   Upgrade OpenSSH on 14 hosts ....................... In progress
 *   Platform team
 *   14 of 31 findings resolved   2 d overdue
 * A tap opens the task.
 */
export function TaskPhoneCard({
  task,
  owner,
  onOpen,
}: {
  task: RemediationTask
  owner: string
  /** Opens the quick view instead of the page on a plain tap. */
  onOpen?: () => void
}) {
  const { t } = useTranslation()
  return (
    <div data-slot="task-card" className="flex min-w-0 flex-col gap-1 px-3 py-3">
      <div className="flex min-w-0 items-center justify-between gap-3">
        <Link
          href={`/remediation/tasks/${task.id}`}
          onClick={onOpen ? (e) => opensSheet(e, onOpen) : undefined}
          data-cut-tooltip
          className="min-w-0 truncate font-medium hover:underline"
          title={nameOrUntitled(task.title, t)}
        >
          {nameOrUntitled(task.title, t)}
        </Link>
        <TaskStatePill state={task.state} className="shrink-0" />
      </div>
      <TaskPlace place={task.place} />
      <p className="text-meta truncate" title={owner}>
        {owner}
      </p>
      <MetaLine
        items={[
          <span key="progress" className="tabular-nums">
            {t('remediationHub.tasks.verifiedOf', undefined, {
              verified: task.counts.verified,
              total: task.counts.total,
            })}
          </span>,
          <DeadlinePill key="deadline" task={task} />,
        ]}
      />
    </div>
  )
}
