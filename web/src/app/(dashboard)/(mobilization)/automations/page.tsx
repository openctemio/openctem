'use client'

import { ActivePill } from '@/features/shared/components/active-pill'
import { formatRate, rateOf } from '@/lib/format-metric'
import { useState, useCallback } from 'react'
import { useNodesState, useEdgesState, type Edge } from '@xyflow/react'

import { Main } from '@/components/layout'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { confirmName } from '@/lib/confirm-name'
import { useTranslation } from '@/context/i18n-provider'
import type { ColumnDef } from '@tanstack/react-table'
import {
  DataTable,
  DataTableColumnHeader,
  EmptyState,
  PageHeader,
  PageStack,
  RunStatusBadge,
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  DetailStat,
  DetailStatGrid,
} from '@/features/shared'
import { useRouteGate } from '@/features/shared/hooks/use-route-gate'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { useUrlFilter } from '@/hooks/use-url-param'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { ChipList } from '@/features/assets/components/service-cells'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter,
  DialogBody,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Workflow as WorkflowIcon,
  Play,
  Plus,
  XCircle,
  Zap,
  RefreshCw,
  Save,
  Trash2,
  Eye,
  MoreHorizontal,
  Pencil,
  Copy,
  Clock,
} from 'lucide-react'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { toast } from 'sonner'
import { Can, Permission, useHasPermission } from '@/lib/permissions'
import { get, put, csrfFetch } from '@/lib/api/client'
import { getErrorMessage } from '@/lib/api/error-handler'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { workflowEndpoints } from '@/lib/api/endpoints'
import {
  useWorkflows,
  useWorkflowRuns,
  useTriggerWorkflow,
  useDeleteWorkflow,
  useCreateWorkflow,
  invalidateWorkflowsCache,
  invalidateWorkflowRunsCache,
} from '@/lib/api/workflow-hooks'
import { AutomationOwnerProblemOf } from '@/features/workflows/components/automation-owner-problem'
import { AutomationWorkbench } from '@/features/workflows/components/automation-workbench'
import {
  AutomationRunSheet,
  useRunStatusLabel,
} from '@/features/workflows/components/automation-run-sheet'
import {
  fromApiGraph,
  starterGraph,
  toApiGraph,
  type AutomationNode,
} from '@/features/workflows/lib/automation-graph'
import type {
  Workflow,
  WorkflowRun,
  CreateWorkflowRequest,
  UpdateWorkflowGraphRequest,
} from '@/lib/api/workflow-types'
import { useAutomationLabels } from '@/features/workflows/lib/use-automation-labels'
import { formatDate } from '@/lib/app-locale'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { NameOrUntitled } from '@/features/shared/components/name-or-untitled'
import { nameOrUntitled } from '@/lib/display-name'

type T = ReturnType<typeof useTranslation>['t']

// Helper to format relative time
function formatRelativeTime(dateStr: string, t: T): string {
  const date = new Date(dateStr)
  const now = new Date()
  const diffMs = now.getTime() - date.getTime()
  const diffMins = Math.floor(diffMs / (1000 * 60))
  const diffHours = Math.floor(diffMs / (1000 * 60 * 60))
  const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24))

  if (diffMins < 1) return t('automations.time.justNow', 'just now')
  if (diffMins < 60) return t('automations.time.minutesAgo', '{n} min ago', { n: diffMins })
  if (diffHours < 24) return t('automations.time.hoursAgo', '{n} h ago', { n: diffHours })
  if (diffDays < 7) return t('automations.time.daysAgo', '{n} d ago', { n: diffDays })
  return formatDate(date)
}

// Helper to get trigger type display
function getTriggerDisplay(
  workflow: Workflow,
  t: T,
  triggerLabel: (type: string) => string
): string {
  const none = t('automations.trigger.none', 'No trigger configured')
  // A list answer carries the kind of the trigger, not the nodes.
  if (workflow.summary && !workflow.nodes) {
    return workflow.summary.trigger_type ? triggerLabel(workflow.summary.trigger_type) : none
  }
  if (!workflow.nodes || workflow.nodes.length === 0) return none
  const triggerNode = workflow.nodes.find((n) => n.node_type === 'trigger')
  if (!triggerNode) return none
  const triggerType = triggerNode.config?.trigger_type
  if (!triggerType) return triggerNode.name
  return triggerLabel(triggerType)
}

// Flag for a stored workflow that uses a trigger/action the platform does not
// run. The API refuses to activate or save it as is.
function UnsupportedBadge({ features }: { features: string[] }) {
  const { t } = useTranslation()
  const labels = useAutomationLabels()
  if (features.length === 0) return null
  return (
    <Badge
      variant="outline"
      className="border-warning/30 bg-warning/10 text-warning text-xs"
      title={t('automations.unsupported.badgeTitle', 'Removed types: {features}', {
        features: features.map(labels.feature).join(', '),
      })}
    >
      {t('automations.unsupported.badge', 'Removed type')}
    </Badge>
  )
}

// The names of a workflow's steps: from its nodes when it has them, else from
// the kinds a list answer carries.
function getActionNames(
  workflow: Workflow,
  labels: ReturnType<typeof useAutomationLabels>,
  conditionLabel: string
): string[] {
  if (!workflow.nodes) {
    return (workflow.summary?.steps ?? []).map((s) =>
      s.node_type === 'action' && s.kind
        ? labels.action(s.kind)
        : s.node_type === 'notification' && s.kind
          ? labels.notification(s.kind)
          : s.node_type === 'condition'
            ? conditionLabel
            : (s.kind ?? s.node_type)
    )
  }
  return workflow.nodes
    .filter((n) => n.node_type === 'action' || n.node_type === 'notification')
    .map((n) => n.name)
}

// Run now starts the workflow's actions for real (notifications, ticket and
// other changes), so it asks first. One dialog for the row menu and the sheet.
function WorkflowRunDialog({
  workflow,
  onClose,
}: {
  workflow: Workflow | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  const { trigger } = useTriggerWorkflow(workflow?.id ?? '')

  const handleRun = async () => {
    if (!workflow) return
    try {
      await trigger({ trigger_type: 'manual' })
      toast.success(
        t('automations.toast.triggered', 'Workflow "{name}" triggered successfully', {
          name: workflow.name,
        })
      )
      await invalidateWorkflowRunsCache()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('automations.toast.triggerFailed', 'Could not trigger workflow "{name}"', {
            name: workflow.name,
          })
        )
      )
    } finally {
      onClose()
    }
  }

  return (
    <ConfirmDialog
      open={workflow !== null}
      onOpenChange={(open) => !open && onClose()}
      title={t('confirm.automation.runTitle', undefined, { name: workflow?.name ?? '' })}
      desc={t('confirm.automation.runDesc')}
      confirmText={t('confirm.automation.runBtn')}
      handleConfirm={handleRun}
    />
  )
}

export default function WorkflowsPage() {
  // Active tab in the URL (?tab=) so a reload or shared link keeps the view.
  const [tab, setTab] = useUrlFilter('tab', 'workflows')
  const [nodes, setNodes, onNodesChange] = useNodesState<AutomationNode>(starterGraph().nodes)
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([])
  const [selectedWorkflow, setSelectedWorkflow] = useState<Workflow | null>(null)
  // The workflow waiting for delete confirmation. Its id keys the delete
  // mutation, so the hook has the right URL by the time the user confirms.
  const [pendingDelete, setPendingDelete] = useState<Workflow | null>(null)
  // Run now and switching a workflow on start its actions: both ask first.
  const [pendingRun, setPendingRun] = useState<Workflow | null>(null)
  const [pendingActivate, setPendingActivate] = useState<Workflow | null>(null)
  const deleteWorkflowId = pendingDelete?.id ?? null
  const { t } = useTranslation()
  const labels = useAutomationLabels()
  const runStatusLabel = useRunStatusLabel()
  const canWrite = useHasPermission(Permission.AutomationsWrite)
  const canPublish = useHasPermission(Permission.AutomationsPublish)
  // The row menu follows the API's own route gates, with the sentence a
  // refusal would carry: one name per permission before and after the click.
  const writeGate = useRouteGate('POST /api/v1/workflows')
  const runGate = useRouteGate('POST /api/v1/workflows/{id}/runs')
  const deleteGate = useRouteGate('DELETE /api/v1/workflows/{id}')
  // The run whose trace is open (a row of Recent executions).
  const [openRunId, setOpenRunId] = useState<string | null>(null)
  const triggerOf = (w: Workflow) => getTriggerDisplay(w, t, labels.trigger)
  const [isCreateDialogOpen, setIsCreateDialogOpen] = useState(false)
  const [newWorkflowName, setNewWorkflowName] = useState('')
  const [createNameError, setCreateNameError] = useState<string | null>(null)
  const createNameField = fieldErrorProps('workflow-name', createNameError)
  const [newWorkflowDescription, setNewWorkflowDescription] = useState('')

  // Visual Builder state
  const [editingWorkflow, setEditingWorkflow] = useState<Workflow | null>(null)
  const [isSaveDialogOpen, setIsSaveDialogOpen] = useState(false)
  const [saveWorkflowName, setSaveWorkflowName] = useState('')
  const [saveWorkflowDescription, setSaveWorkflowDescription] = useState('')
  const [isSaving, setIsSaving] = useState(false)

  // Fetch workflows from API
  const {
    data: workflowsData,
    isLoading: workflowsLoading,
    error: workflowsError,
  } = useWorkflows({ per_page: 50 })

  // Fetch recent workflow runs
  const {
    data: runsData,
    isLoading: runsLoading,
    error: runsError,
    mutate: retryRuns,
  } = useWorkflowRuns({ per_page: 10 })

  // Delete workflow mutation
  const { trigger: deleteWorkflow, isMutating: isDeleting } = useDeleteWorkflow(
    deleteWorkflowId || ''
  )

  // Create workflow mutation
  const { trigger: createWorkflow, isMutating: isCreating } = useCreateWorkflow()

  // Back to the starter graph: one manual trigger, nothing else.
  const resetCanvas = useCallback(() => {
    const g = starterGraph()
    setNodes(g.nodes)
    setEdges(g.edges)
  }, [setNodes, setEdges])

  const handleSaveWorkflow = () => {
    // Check if we have at least one trigger node
    const hasTrigger = nodes.some((n) => n.type === 'trigger')
    if (!hasTrigger) {
      toast.error(
        t('automations.toast.needTrigger', 'Workflow must have at least one trigger node')
      )
      return
    }

    if (editingWorkflow) {
      // Editing existing workflow - save directly
      handleSaveExistingWorkflow()
    } else {
      // New workflow - open save dialog to get name
      setSaveWorkflowName('')
      setSaveWorkflowDescription('')
      setIsSaveDialogOpen(true)
    }
  }

  const handleSaveExistingWorkflow = async () => {
    if (!editingWorkflow) return

    setIsSaving(true)
    try {
      const { nodes: apiNodes, edges: apiEdges } = toApiGraph(nodes, edges)

      // Use the atomic graph update API to replace all nodes and edges
      const request: UpdateWorkflowGraphRequest = {
        name: editingWorkflow.name,
        description: editingWorkflow.description,
        tags: editingWorkflow.tags,
        nodes: apiNodes,
        edges: apiEdges,
      }

      // Atomic update - replaces entire graph in a single transaction
      const updated = await put<Workflow>(
        workflowEndpoints.updateGraph(editingWorkflow.id),
        request
      )

      toast.success(
        t('automations.toast.saved', 'Workflow "{name}" saved successfully', {
          name: editingWorkflow.name,
        })
      )
      await invalidateWorkflowsCache()
      // Stay on the saved draft: simulate, preview and going live follow a save.
      setEditingWorkflow(updated ?? editingWorkflow)
    } catch (err) {
      console.error('Failed to save workflow:', err)
      toast.error(
        getErrorMessage(err, t('automations.toast.saveFailed', 'Could not save workflow'))
      )
    } finally {
      setIsSaving(false)
    }
  }

  const handleSaveNewWorkflow = async () => {
    if (!saveWorkflowName.trim()) {
      toast.error(t('automations.toast.enterName', 'Enter a workflow name'))
      return
    }

    setIsSaving(true)
    try {
      const { nodes: apiNodes, edges: apiEdges } = toApiGraph(nodes, edges)

      const request: CreateWorkflowRequest = {
        name: saveWorkflowName.trim(),
        description: saveWorkflowDescription.trim() || undefined,
        nodes: apiNodes,
        edges: apiEdges,
      }

      const newWorkflow = await createWorkflow(request)
      toast.success(
        t('automations.toast.created', 'Workflow "{name}" created successfully', {
          name: saveWorkflowName,
        })
      )
      await invalidateWorkflowsCache()

      // Set as editing workflow so future saves update this workflow
      if (newWorkflow) {
        setEditingWorkflow(newWorkflow)
      }

      setIsSaveDialogOpen(false)
      setSaveWorkflowName('')
      setSaveWorkflowDescription('')
    } catch (err) {
      console.error('Failed to create workflow:', err)
      toast.error(
        getErrorMessage(err, t('automations.toast.createFailed', 'Could not create workflow'))
      )
    } finally {
      setIsSaving(false)
    }
  }

  const handleDuplicateWorkflow = async (workflow: Workflow) => {
    try {
      // List items may omit nodes/edges; fetch the full definition to clone.
      const full =
        workflow.nodes && workflow.edges
          ? workflow
          : await get<Workflow>(`/api/v1/workflows/${workflow.id}`)
      await createWorkflow({
        name: t('automations.copyName', '{name} (copy)', { name: full.name }),
        description: full.description,
        nodes: (full.nodes ?? []).map((n) => ({
          node_key: n.node_key,
          node_type: n.node_type,
          name: n.name,
          description: n.description,
          ui_position: n.ui_position,
          config: n.config,
        })),
        edges: (full.edges ?? []).map((e) => ({
          source_node_key: e.source_node_key,
          target_node_key: e.target_node_key,
          source_handle: e.source_handle,
          label: e.label,
        })),
      })
      toast.success(
        t('automations.toast.duplicated', 'Duplicated "{name}"', { name: workflow.name })
      )
      await invalidateWorkflowsCache()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('automations.toast.duplicateFailed', 'Could not duplicate workflow'))
      )
    }
  }

  const handleDeleteWorkflow = async (workflow: Workflow) => {
    try {
      await deleteWorkflow()
      toast.success(
        t('confirm.automation.deleted', 'Workflow "{name}" deleted', { name: workflow.name })
      )
      setPendingDelete(null)
      await invalidateWorkflowsCache()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('automations.toast.deleteFailed', 'Could not delete workflow: {name}', {
            name: workflow.name,
          })
        )
      )
    }
  }

  const handleToggleWorkflow = async (workflow: Workflow, enabled: boolean) => {
    try {
      const response = await csrfFetch(`/api/v1/workflows/${workflow.id}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: enabled }),
      })
      if (!response.ok) {
        throw new Error(t('automations.toast.updateFailed', 'Could not update workflow'))
      }
      toast.success(
        enabled
          ? t('automations.toast.activated', 'Workflow activated: {name}', { name: workflow.name })
          : t('automations.toast.deactivated', 'Workflow deactivated: {name}', {
              name: workflow.name,
            })
      )
      await invalidateWorkflowsCache()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          enabled
            ? t('automations.toast.activateFailed', 'Could not activate workflow: {name}', {
                name: workflow.name,
              })
            : t('automations.toast.deactivateFailed', 'Could not deactivate workflow: {name}', {
                name: workflow.name,
              })
        )
      )
    }
  }

  const handleViewWorkflow = (workflow: Workflow) => {
    setSelectedWorkflow(workflow)
  }

  const handleEditInBuilder = async (listed: Workflow) => {
    // List items may omit the graph; load the full automation to edit it.
    let workflow = listed
    if (!listed.nodes) {
      try {
        workflow = await get<Workflow>(workflowEndpoints.get(listed.id))
      } catch (err) {
        toast.error(
          getErrorMessage(err, t('automations.toast.loadFailed', 'Could not load the workflow'))
        )
        return
      }
    }
    // Load the workflow into the visual builder for editing
    setEditingWorkflow(workflow)
    // A workflow without nodes opens as the starter graph (one manual trigger).
    const graph = fromApiGraph(workflow.nodes, workflow.edges)
    setNodes(graph.nodes)
    setEdges(graph.edges)
    setSelectedWorkflow(null)
    setTab('builder')
    toast.info(
      t('automations.toast.loadedIntoBuilder', 'Loaded "{name}" into the builder.', {
        name: workflow.name,
      })
    )
  }

  const handleCreateWorkflow = async () => {
    if (!newWorkflowName.trim()) {
      setCreateNameError(t('automations.toast.enterName', 'Enter a workflow name'))
      document.getElementById('workflow-name')?.focus()
      return
    }

    let created: Workflow | undefined
    try {
      // Create workflow with a default manual trigger node
      const request: CreateWorkflowRequest = {
        name: newWorkflowName.trim(),
        description: newWorkflowDescription.trim() || undefined,
        nodes: [
          {
            node_key: 'trigger_1',
            node_type: 'trigger',
            name: 'Manual Trigger',
            // i18n-ok: stored workflow data sent to the API, not rendered text
            description: 'Manually triggered workflow',
            ui_position: { x: 250, y: 50 },
            config: {
              trigger_type: 'manual',
            },
          },
        ],
        edges: [],
      }

      created = await createWorkflow(request)
      toast.success(
        t('automations.toast.created', 'Workflow "{name}" created successfully', {
          name: newWorkflowName,
        })
      )
      await invalidateWorkflowsCache()
      setIsCreateDialogOpen(false)
      setNewWorkflowName('')
      setNewWorkflowDescription('')
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('automations.toast.createFailed', 'Could not create workflow'))
      )
      return
    }
    // The dialog promised the builder: open it on the new automation. The
    // automation exists by now, so a failure here is not a failed create.
    if (created?.id) {
      try {
        await handleEditInBuilder(created)
      } catch (err) {
        console.error('Failed to open the new workflow in the builder:', err)
        toast.error(
          t(
            'automations.toast.openFailed',
            'The automation was created, but the builder could not open it.'
          )
        )
      }
    }
  }

  const workflows = workflowsData?.items ?? []
  const runs = runsData?.items ?? []
  const workflowNameById = new Map(workflows.map((w) => [w.id, w.name]))

  const workflowColumns: ColumnDef<Workflow>[] = [
    {
      accessorKey: 'name',
      meta: { kind: 'name' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('automations.columns.workflow', 'Workflow')}
        />
      ),
      cell: ({ row }) => (
        <div className="min-w-0">
          <div className="flex min-w-0 items-center gap-2">
            <p className="truncate text-sm font-medium">
              <NameOrUntitled
                name={row.original.name}
                fallback={t('automations.untitled', 'Untitled workflow')}
              />
            </p>
            <UnsupportedBadge features={row.original.unsupported_features ?? []} />
            {row.original.draft_changed && (
              <Badge variant="outline" className="shrink-0">
                {t('automations.version.unpublished', 'Unpublished changes')}
              </Badge>
            )}
          </div>
          {row.original.description && (
            <p className="truncate text-xs text-muted-foreground">{row.original.description}</p>
          )}
        </div>
      ),
    },
    {
      id: 'status',
      meta: { kind: 'status' },
      accessorFn: (w) => (w.is_active ? 'active' : 'inactive'),
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('automations.columns.status', 'Status')} />
      ),
      cell: ({ row }) => (
        <Badge variant={row.original.is_active ? 'outline' : 'secondary'}>
          {row.original.is_active
            ? t('automations.status.active', 'Active')
            : t('automations.status.inactive', 'Inactive')}
        </Badge>
      ),
    },
    {
      id: 'trigger',
      meta: { kind: 'status' },
      enableSorting: false,
      header: t('automations.columns.trigger', 'Trigger'),
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-sm text-muted-foreground">
          {triggerOf(row.original)}
        </span>
      ),
    },
    {
      id: 'actions_list',
      meta: { kind: 'tags', dropOrder: 1 },
      enableSorting: false,
      header: t('automations.columns.steps', 'Steps'),
      cell: ({ row }) => {
        const actions = getActionNames(
          row.original,
          labels,
          t('automations.canvas.kindCondition', 'Condition')
        )
        if (actions.length === 0) return <EmptyCell />
        return (
          <ChipList
            label={t('automations.columns.stepsLabel', 'steps')}
            items={actions.map((action, idx) => ({
              key: `${idx}`,
              text: action,
              node: <Badge variant="outline">{action}</Badge>,
            }))}
          />
        )
      },
    },
    {
      accessorKey: 'total_runs',
      meta: { kind: 'number' },
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('automations.columns.runs', 'Runs')} />
      ),
      cell: ({ row }) => <span className="text-sm tabular-nums">{row.original.total_runs}</span>,
    },
    {
      // The success rate is its own figure: beside the count it was cut at
      // the count's width.
      id: 'success_rate',
      meta: { kind: 'number', dropOrder: 2 },
      enableSorting: false,
      header: t('automations.columns.success', 'Success'),
      cell: ({ row }) => {
        const w = row.original
        const rate = rateOf(w.successful_runs, w.total_runs)
        if (rate == null) return <EmptyCell />
        return <span className="text-sm tabular-nums">{formatRate(rate)}</span>
      },
    },
    {
      accessorKey: 'last_run_at',
      meta: { kind: 'datetime-recent' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('automations.columns.lastRun', 'Last run')}
        />
      ),
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-sm text-muted-foreground">
          {row.original.last_run_at
            ? formatRelativeTime(row.original.last_run_at, t)
            : t('automations.lastRun.never', 'Never')}
        </span>
      ),
    },
    {
      id: 'enabled',
      meta: { kind: 'status-edit' },
      enableSorting: false,
      header: t('automations.columns.enabled', 'Enabled'),
      cell: ({ row }) => {
        // An unsupported workflow can be switched off, never on (API 400).
        const blocked =
          !canPublish ||
          (!row.original.is_active && (row.original.unsupported_features ?? []).length > 0)
        return (
          <div onClick={(e) => e.stopPropagation()}>
            <Switch
              checked={row.original.is_active}
              disabled={blocked}
              title={
                !canPublish
                  ? t('automations.golive.noPermission', 'Needs the publish permission')
                  : blocked
                    ? t(
                        'automations.unsupported.switchTitle',
                        'Uses an unsupported trigger or action'
                      )
                    : undefined
              }
              onCheckedChange={(checked) =>
                checked
                  ? setPendingActivate(row.original)
                  : void handleToggleWorkflow(row.original, false)
              }
              aria-label={
                row.original.is_active
                  ? t('automations.switch.deactivate', 'Deactivate workflow')
                  : t('automations.switch.activate', 'Activate workflow')
              }
            />
          </div>
        )
      },
    },
    {
      id: 'actions',
      meta: { kind: 'actions' },
      enableHiding: false,
      cell: ({ row }) => {
        const workflow = row.original
        const label = t('common.actionMenu.label', 'Actions for {name}', { name: workflow.name })
        const items: ActionMenuEntry[] = [
          {
            id: 'view',
            label: t('automations.menu.viewDetails', 'View details'),
            icon: Eye,
            onSelect: () => handleViewWorkflow(workflow),
          },
          {
            id: 'edit-in-builder',
            label: t('automations.menu.editInBuilder', 'Edit in builder'),
            icon: Pencil,
            // Saving from the builder and duplicating both create or change a
            // workflow: off, with the reason, for a person who may not.
            disabledReason: writeGate.reason || undefined,
            onSelect: () => handleEditInBuilder(workflow),
          },
          {
            id: 'run-now',
            label: t('automations.menu.runNow', 'Run now'),
            icon: Play,
            disabledReason: runGate.reason || undefined,
            onSelect: () => setPendingRun(workflow),
          },
          {
            id: 'duplicate',
            section: 'duplicate',
            label: t('automations.menu.duplicate', 'Duplicate'),
            icon: Copy,
            disabledReason: writeGate.reason || undefined,
            onSelect: () => handleDuplicateWorkflow(workflow),
          },
          {
            id: 'delete',
            label: t('confirm.delete', 'Delete'),
            icon: Trash2,
            destructive: true,
            disabledReason: !deleteGate.allowed
              ? deleteGate.reason
              : isDeleting && deleteWorkflowId === workflow.id
                ? t('automations.menu.deletingReason', 'This automation is being deleted.')
                : undefined,
            onSelect: () => setPendingDelete(workflow),
          },
        ]
        return (
          <ActionMenu
            title={nameOrUntitled(workflow.name, t, t('automations.untitled', 'Untitled workflow'))}
            label={label}
            items={items}
            trigger={
              <Button variant="ghost" size="icon-sm" className="p-0" aria-label={label}>
                <MoreHorizontal className="h-4 w-4" aria-hidden />
              </Button>
            }
          />
        )
      },
    },
  ]

  const runColumns: ColumnDef<WorkflowRun>[] = [
    {
      id: 'workflow',
      meta: { kind: 'name' },
      accessorFn: (run) =>
        workflowNameById.get(run.workflow_id) ?? t('automations.runs.fallbackName', 'Workflow run'),
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('automations.columns.workflow', 'Workflow')}
        />
      ),
      cell: ({ getValue }) => <p className="truncate text-sm font-medium">{getValue<string>()}</p>,
    },
    {
      accessorKey: 'status',
      meta: { kind: 'status' },
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title={t('automations.columns.status', 'Status')} />
      ),
      cell: ({ row }) => (
        <RunStatusBadge status={row.original.status} label={runStatusLabel(row.original.status)} />
      ),
    },
    {
      id: 'mode',
      meta: { kind: 'status' },
      enableSorting: false,
      header: t('automations.columns.mode', 'Mode'),
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.mode === 'simulate'
            ? t('automations.mode.simulate', 'Simulate')
            : t('automations.mode.live', 'Live')}
        </span>
      ),
    },
    {
      id: 'nodes',
      meta: { kind: 'number' },
      enableSorting: false,
      header: t('automations.columns.nodes', 'Nodes'),
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-sm tabular-nums">
          {row.original.completed_nodes}/{row.original.total_nodes}
          {row.original.failed_nodes > 0 && (
            <span className="ms-1.5 text-destructive">
              {t('automations.runs.failedNodes', '({n} failed)', { n: row.original.failed_nodes })}
            </span>
          )}
        </span>
      ),
    },
    {
      id: 'duration',
      meta: { kind: 'number' },
      enableSorting: false,
      header: t('automations.columns.duration', 'Duration'),
      cell: ({ row }) => {
        const run = row.original
        const duration =
          run.started_at && run.completed_at
            ? `${((new Date(run.completed_at).getTime() - new Date(run.started_at).getTime()) / 1000).toFixed(1)}s`
            : run.started_at
              ? t('automations.runs.running', 'Running…')
              : '—'
        return <span className="text-sm tabular-nums text-muted-foreground">{duration}</span>
      },
    },
    {
      accessorKey: 'created_at',
      meta: { kind: 'datetime-recent' },
      header: ({ column }) => (
        <DataTableColumnHeader
          column={column}
          title={t('automations.columns.started', 'Started')}
        />
      ),
      cell: ({ row }) => (
        <span className="whitespace-nowrap text-sm text-muted-foreground">
          {formatRelativeTime(row.original.created_at, t)}
        </span>
      ),
    },
  ]

  const tableSkeleton = (
    <div className="space-y-px overflow-hidden rounded-xl border">
      {[1, 2, 3, 4].map((i) => (
        <Skeleton key={i} className="h-12 w-full rounded-none" />
      ))}
    </div>
  )

  return (
    <>
      <Main>
        <PageStack>
          <PageHeader
            title={t('automations.page.title', 'Automations')}
            description={t(
              'automations.page.description',
              'When something happens, do something: notify, assign, open a ticket or run a saved scan.'
            )}
          >
            <Can permission={Permission.AutomationsWrite} mode="disable">
              <Button size="sm" onClick={() => setIsCreateDialogOpen(true)}>
                <Plus className="h-4 w-4" />
                {t('automations.page.newWorkflow', 'New workflow')}
              </Button>
            </Can>
          </PageHeader>

          <Tabs value={tab} onValueChange={setTab}>
            <TabsList>
              <TabsTrigger value="workflows">
                {t('automations.tabs.workflows', 'Workflows')}
              </TabsTrigger>
              <TabsTrigger value="executions">
                {t('automations.tabs.executions', 'Recent executions')}
              </TabsTrigger>
              <TabsTrigger value="builder">
                {t('automations.tabs.builder', 'Visual builder')}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="workflows">
              {workflowsLoading ? (
                tableSkeleton
              ) : workflows.length === 0 && !workflowsError ? (
                <EmptyState
                  icon={WorkflowIcon}
                  title={t('automations.empty.title', 'No workflows yet')}
                  description={t(
                    'automations.empty.description',
                    'Create your first automation workflow.'
                  )}
                />
              ) : (
                <DataTable
                  columns={workflowColumns}
                  data={workflows}
                  error={workflowsError}
                  onRetry={() => invalidateWorkflowsCache()}
                  errorTitle={t('automations.error.workflows', 'workflows')}
                  searchKey="name"
                  searchPlaceholder={t('automations.table.searchPlaceholder', 'Search workflows…')}
                  getRowId={(w) => w.id}
                  onRowClick={handleViewWorkflow}
                  emptyMessage={t('automations.table.noMatch', 'No workflows match')}
                />
              )}
            </TabsContent>

            <TabsContent value="executions">
              {runsLoading ? (
                tableSkeleton
              ) : runs.length === 0 && !runsError ? (
                <EmptyState
                  icon={Clock}
                  title={t('automations.executions.emptyTitle', 'No executions yet')}
                  description={t(
                    'automations.executions.emptyDescription',
                    'Run a workflow to see its execution history here.'
                  )}
                />
              ) : (
                <DataTable
                  columns={runColumns}
                  data={runs}
                  error={runsError}
                  onRetry={() => void retryRuns()}
                  errorTitle={t('automations.error.runs', 'workflow runs')}
                  showSearch={false}
                  showColumnToggle={false}
                  showPagination={false}
                  getRowId={(r) => r.id}
                  onRowClick={(r) => setOpenRunId(r.id)}
                  toolbarStart={
                    <span className="text-sm text-muted-foreground">
                      {t('automations.executions.latest', 'Latest {n} runs', { n: runs.length })}
                    </span>
                  }
                />
              )}
            </TabsContent>

            <TabsContent value="builder">
              <Card>
                <CardHeader>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0">
                      <CardTitle className="flex flex-wrap items-center gap-2">
                        {t('automations.builder.title', 'Visual workflow builder')}
                        {editingWorkflow && (
                          <Badge variant="secondary" className="font-normal">
                            {t('automations.builder.editing', 'Editing: {name}', {
                              name: editingWorkflow.name,
                            })}
                          </Badge>
                        )}
                      </CardTitle>
                      <CardDescription>
                        {editingWorkflow
                          ? t(
                              'automations.builder.hintEditing',
                              'Make changes and click Save to update the workflow'
                            )
                          : t(
                              'automations.builder.hintNew',
                              'Add steps after the trigger, connect them and set each one up'
                            )}
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {editingWorkflow && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            setEditingWorkflow(null)
                            resetCanvas()
                          }}
                        >
                          <XCircle className="h-4 w-4" />
                          {t('automations.builder.clear', 'Clear')}
                        </Button>
                      )}
                      <Button variant="outline" size="sm" onClick={resetCanvas}>
                        <RefreshCw className="h-4 w-4" />
                        {t('automations.builder.reset', 'Reset')}
                      </Button>
                      <Button
                        size="sm"
                        onClick={handleSaveWorkflow}
                        disabled={isSaving || !canWrite}
                      >
                        <Save className="h-4 w-4" />
                        {isSaving
                          ? t('automations.builder.saving', 'Saving...')
                          : editingWorkflow
                            ? t('automations.builder.saveChanges', 'Save changes')
                            : t('automations.builder.saveWorkflow', 'Save workflow')}
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="p-0">
                  <AutomationWorkbench
                    workflow={editingWorkflow}
                    nodes={nodes}
                    edges={edges}
                    setNodes={setNodes}
                    setEdges={setEdges}
                    onNodesChange={onNodesChange}
                    onEdgesChange={onEdgesChange}
                  />
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </PageStack>
        <WorkflowRunDialog workflow={pendingRun} onClose={() => setPendingRun(null)} />
        <ConfirmDialog
          open={pendingActivate !== null}
          onOpenChange={(open) => !open && setPendingActivate(null)}
          title={t('confirm.automation.activateTitle', undefined, {
            name: pendingActivate?.name ?? '',
          })}
          desc={t('confirm.automation.activateDesc')}
          confirmText={t('confirm.automation.activateBtn')}
          handleConfirm={async () => {
            const workflow = pendingActivate
            setPendingActivate(null)
            if (workflow) await handleToggleWorkflow(workflow, true)
          }}
        />
        <ConfirmDialog
          open={pendingDelete !== null}
          onOpenChange={(open) => !open && !isDeleting && setPendingDelete(null)}
          destructive
          title={t('confirm.automation.deleteTitle', 'Delete workflow "{name}"?', {
            name: pendingDelete?.name ?? '',
          })}
          desc={t(
            'confirm.automation.deleteDesc',
            'The workflow and its steps are deleted and its triggers stop starting it. This cannot be undone.'
          )}
          confirmText={
            isDeleting ? t('confirm.deleting', 'Deleting…') : t('confirm.automation.deleteBtn')
          }
          isLoading={isDeleting}
          typeToConfirm={
            pendingDelete ? confirmName(pendingDelete.name, pendingDelete.id) : undefined
          }
          handleConfirm={() => (pendingDelete ? handleDeleteWorkflow(pendingDelete) : undefined)}
        />
      </Main>

      {openRunId &&
        (() => {
          const run = runs.find((r) => r.id === openRunId)
          const wf = run ? workflows.find((w) => w.id === run.workflow_id) : undefined
          return (
            <AutomationRunSheet
              runId={openRunId}
              workflowName={wf?.name}
              nodeName={(key) => wf?.nodes?.find((n) => n.node_key === key)?.name}
              onClose={() => setOpenRunId(null)}
            />
          )
        })()}

      {/* Workflow Detail Sheet */}
      {selectedWorkflow &&
        (() => {
          const wf = selectedWorkflow
          const successRate = rateOf(wf.successful_runs, wf.total_runs)
          const actions = getActionNames(
            wf,
            labels,
            t('automations.canvas.kindCondition', 'Condition')
          )
          const unsupported = wf.unsupported_features ?? []
          return (
            <DetailSheet
              open
              onOpenChange={(open) => !open && setSelectedWorkflow(null)}
              width="lg"
              header={
                <DetailHeader
                  title={wf.name}
                  titleFallback={t('automations.untitled', 'Untitled workflow')}
                  badges={
                    <>
                      <ActivePill
                        active={!!wf.is_active}
                        activeLabel={t('automations.status.active', 'Active')}
                        inactiveLabel={t('automations.status.inactive', 'Inactive')}
                      />
                      <Badge variant="outline" className="text-xs">
                        {wf.mode === 'live'
                          ? t('automations.mode.live', 'Live')
                          : t('automations.mode.simulate', 'Simulate')}
                      </Badge>
                      <UnsupportedBadge features={unsupported} />
                    </>
                  }
                  meta={[triggerOf(wf)]}
                  actions={
                    <>
                      <Button size="sm" onClick={() => setPendingRun(wf)}>
                        <Play className="h-4 w-4" />
                        {t('automations.menu.runNow', 'Run now')}
                      </Button>
                      <Can permission={Permission.AutomationsWrite} mode="disable">
                        <Button size="sm" variant="outline" onClick={() => handleEditInBuilder(wf)}>
                          <Pencil className="h-4 w-4" />
                          {t('automations.detail.edit', 'Edit')}
                        </Button>
                      </Can>
                    </>
                  }
                  onClose={() => setSelectedWorkflow(null)}
                />
              }
            >
              <div className="space-y-5">
                <AutomationOwnerProblemOf workflowId={wf.id} />
                {wf.disabled_reason === 'uses_removed_type' && (
                  <Alert>
                    <AlertTitle>
                      {t('automations.disabled.title', 'Switched off by the platform')}
                    </AlertTitle>
                    <AlertDescription>
                      {t(
                        'automations.disabled.removedType',
                        'Switched off: a step uses a type the platform no longer runs. Replace or remove the step marked "Removed type", then publish again.'
                      )}
                    </AlertDescription>
                  </Alert>
                )}
                {unsupported.length > 0 && (
                  <Alert variant="destructive">
                    <AlertTitle>
                      {t('automations.unsupported.alertTitle', 'Uses an unsupported step')}
                    </AlertTitle>
                    <AlertDescription>
                      {unsupported.length === 1
                        ? t(
                            'automations.unsupported.alertOne',
                            '{features} is not run by the platform. Remove it before activating or saving this workflow.',
                            { features: unsupported.map(labels.feature).join(', ') }
                          )
                        : t(
                            'automations.unsupported.alertMany',
                            '{features} are not run by the platform. Remove them before activating or saving this workflow.',
                            { features: unsupported.map(labels.feature).join(', ') }
                          )}
                    </AlertDescription>
                  </Alert>
                )}
                <DetailStatGrid aria-label={t('automations.detail.runsAria', 'Runs')}>
                  <DetailStat
                    label={t('automations.detail.totalRuns', 'Total runs')}
                    value={wf.total_runs}
                  />
                  <DetailStat
                    label={t('automations.detail.successRate', 'Success rate')}
                    value={formatRate(successRate ?? 0)}
                    tone={successRate != null && successRate < 0.5 ? 'warning' : 'default'}
                  />
                </DetailStatGrid>

                <DetailSections>
                  <DetailSection title={t('automations.detail.description', 'Description')}>
                    <p className="text-sm text-muted-foreground">
                      {wf.description || t('automations.detail.noDescription', 'No description')}
                    </p>
                  </DetailSection>

                  <DetailSection title={t('automations.detail.trigger', 'Trigger')} icon={Zap}>
                    <p className="text-sm">{triggerOf(wf)}</p>
                  </DetailSection>

                  <DetailSection
                    title={t('automations.detail.actions', 'Actions')}
                    icon={Play}
                    count={actions.length}
                  >
                    {actions.length > 0 ? (
                      <ol className="divide-y rounded-lg border">
                        {actions.map((action, idx) => (
                          <li key={idx} className="flex items-center gap-2 px-3 py-2 text-sm">
                            <span className="w-5 text-xs text-muted-foreground tabular-nums">
                              {idx + 1}
                            </span>
                            <span className="min-w-0 break-words">{action}</span>
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <p className="text-sm text-muted-foreground">
                        {t('automations.detail.noActions', 'No actions configured')}
                      </p>
                    )}
                  </DetailSection>

                  {wf.tags && wf.tags.length > 0 && (
                    <DetailSection
                      title={t('automations.detail.tags', 'Tags')}
                      count={wf.tags.length}
                    >
                      <div className="flex flex-wrap gap-1.5">
                        {wf.tags.map((tag, idx) => (
                          <Badge key={idx} variant="outline">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    </DetailSection>
                  )}
                </DetailSections>
              </div>
            </DetailSheet>
          )
        })()}

      {/* Create Workflow Dialog */}
      <Dialog open={isCreateDialogOpen} onOpenChange={setIsCreateDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('automations.create.title', 'Create workflow')}</DialogTitle>
            <DialogDescription>
              {t(
                'automations.createHint',
                'Add the trigger and steps in the builder after you create it.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label htmlFor="workflow-name">{t('automations.create.name', 'Name')}</Label>
                <Input
                  id="workflow-name"
                  placeholder={t(
                    'automations.create.namePlaceholder',
                    'e.g., Critical Finding Response'
                  )}
                  value={newWorkflowName}
                  onChange={(e) => {
                    setNewWorkflowName(e.target.value)
                    setCreateNameError(null)
                  }}
                  {...createNameField.control}
                />
                <FieldError {...createNameField.message} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="workflow-description">
                  {t('automations.create.descriptionLabel', 'Description (optional)')}
                </Label>
                <Textarea
                  id="workflow-description"
                  placeholder={t(
                    'automations.create.descriptionPlaceholder',
                    'Describe what this workflow does...'
                  )}
                  value={newWorkflowDescription}
                  onChange={(e) => setNewWorkflowDescription(e.target.value)}
                  rows={3}
                />
              </div>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIsCreateDialogOpen(false)}>
              {t('automations.create.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleCreateWorkflow} disabled={isCreating}>
              {isCreating
                ? t('automations.create.creating', 'Creating...')
                : t('automations.create.submit', 'Create workflow')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Save Workflow Dialog (from Visual Builder) */}
      <Dialog open={isSaveDialogOpen} onOpenChange={setIsSaveDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('automations.save.title', 'Save workflow')}</DialogTitle>
            <DialogDescription>
              {t(
                'automations.save.description',
                'Save your workflow design. The workflow will include {nodes, plural, one {# node} other {# nodes}} and {edges, plural, one {# connection} other {# connections}}.',
                { nodes: nodes.length, edges: edges.length }
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-4 py-4">
              <div className="space-y-2">
                <Label htmlFor="save-workflow-name">{t('automations.create.name', 'Name')}</Label>
                <Input
                  id="save-workflow-name"
                  placeholder={t(
                    'automations.create.namePlaceholder',
                    'e.g., Critical Finding Response'
                  )}
                  value={saveWorkflowName}
                  onChange={(e) => setSaveWorkflowName(e.target.value)}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="save-workflow-description">
                  {t('automations.create.descriptionLabel', 'Description (optional)')}
                </Label>
                <Textarea
                  id="save-workflow-description"
                  placeholder={t(
                    'automations.create.descriptionPlaceholder',
                    'Describe what this workflow does...'
                  )}
                  value={saveWorkflowDescription}
                  onChange={(e) => setSaveWorkflowDescription(e.target.value)}
                  rows={3}
                />
              </div>
              <div className="rounded-lg border p-3 bg-muted/50">
                <p className="text-sm font-medium mb-2">
                  {t('automations.save.summary', 'Workflow summary')}
                </p>
                <div className="grid grid-cols-2 gap-2 text-sm text-muted-foreground">
                  <div>
                    {t('automations.save.triggers', 'Triggers: {n}', {
                      n: nodes.filter((n) => n.type === 'trigger').length,
                    })}
                  </div>
                  <div>
                    {t('automations.save.conditions', 'Conditions: {n}', {
                      n: nodes.filter((n) => n.type === 'condition').length,
                    })}
                  </div>
                  <div>
                    {t('automations.save.actions', 'Actions: {n}', {
                      n: nodes.filter((n) => n.type === 'action').length,
                    })}
                  </div>
                  <div>
                    {t('automations.save.notifications', 'Notifications: {n}', {
                      n: nodes.filter((n) => n.type === 'notification').length,
                    })}
                  </div>
                </div>
              </div>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIsSaveDialogOpen(false)}>
              {t('automations.create.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleSaveNewWorkflow} disabled={isSaving || !saveWorkflowName.trim()}>
              {isSaving
                ? t('automations.builder.saving', 'Saving...')
                : t('automations.save.submit', 'Save workflow')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
