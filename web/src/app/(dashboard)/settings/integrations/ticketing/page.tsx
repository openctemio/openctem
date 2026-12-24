'use client'

import { IntegrationHealth } from '@/features/integrations/components/integration-health'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { Main } from '@/components/layout'
import type { ColumnDef } from '@tanstack/react-table'
import {
  PageHeader,
  DataTable,
  DataTableRowActions,
  StackedCell,
  PageStack,
} from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
  DialogForm,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  ArrowUpRight,
  Ticket,
  Plus,
  Settings,
  RefreshCw,
  Route,
  X,
  PlugZap,
  Trash2,
  Webhook,
  SlidersHorizontal,
  KeyRound,
  Unplug,
} from 'lucide-react'
import { confirmName } from '@/lib/confirm-name'
import { ConfirmDialog } from '@/components/confirm-dialog'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { connectionProblem } from '@/features/integrations/lib/connection-status'
import { RoutingRulesDialog } from '@/features/integrations/components/routing-rules-dialog'
import { HealthStatus } from '@/components/ui/health-status'
import {
  useTicketingStatusList,
  type ConnectionStatus,
} from '@/features/integrations/api/use-ticketing-status'
import {
  CONNECTION_STATE_HEALTH,
  connectionCause,
  listState,
  needsAttention,
} from '@/features/integrations/lib/connection-state'
import { JiraChangesSection } from '@/features/integrations/components/jira-changes-line'
import { TicketChangesDialog } from '@/features/integrations/components/ticket-changes-dialog'
import { JiraWebhookDialog } from '@/features/integrations/components/jira-webhook-dialog'
import { TicketCreatePolicyDialog } from '@/features/integrations/components/ticket-create-policy-dialog'
import { mergeShownMapping } from '@/features/integrations/lib/ticketing-mapping'
import { IssueTypeMapping } from '@/features/integrations/components/issue-type-mapping'
import {
  issueTypesForSave,
  readIssueTypes,
  readTicketingHealth,
  type IssueTypeChoices,
} from '@/features/integrations/lib/issue-types'
import {
  useAllIntegrationsApi,
  useCreateIntegrationApi,
  useSyncIntegrationApi,
  useUpdateIntegrationApi,
  useJiraProjectsApi,
  useTestIntegrationApi,
  useDeleteIntegrationApi,
  useDisconnectIntegrationApi,
} from '@/features/integrations/api/use-integrations-api'
import { disconnectedAt } from '@/features/integrations/lib/connection-status'
import type { Integration } from '@/features/integrations/types/integration.types'
import { toast } from 'sonner'
import { SEVERITY_LEVELS, type SeverityLevel } from '@/lib/severity'
import { useSeverityLabel } from '@/hooks/use-scale-labels'
import { mutate } from '@/lib/swr-mutate'
import {
  IntegrationList,
  integrationStatusGroup,
  type IntegrationStatusGroup,
} from '@/features/integrations/components/integration-list'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useAllMappingProfiles } from '@/features/ticket-mapping/api/use-ticket-mapping-api'
import { CreateMappingDialog } from '@/features/ticket-mapping/components/create-mapping-dialog'
import { FieldMappingButton } from '@/features/ticket-mapping/components/field-mapping-button'
import { MappingSummary } from '@/features/ticket-mapping/lib/connection-mapping'
import { presetFromParams } from '@/features/ticket-mapping/lib/mapping-preset'
import type { MappingProfile } from '@/features/ticket-mapping/types/ticket-mapping.types'

/** The API's default Jira priority per severity (shown as the placeholder). */
const DEFAULT_JIRA_PRIORITY: Record<SeverityLevel, string> = {
  critical: 'Highest',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Lowest',
}

// Finding statuses a Jira webhook may set inbound (the API refuses any other on
// save). false_positive/accepted need an approval, resolved needs findings:verify
// and duplicate is a triage decision naming the surviving finding, so a ticket
// can only report work state; "done"-like Jira statuses map to fix_applied.
const INBOUND_FINDING_STATUSES = ['confirmed', 'in_progress', 'fix_applied'] as const

function isInboundFindingStatus(s: string): boolean {
  return (INBOUND_FINDING_STATUSES as readonly string[]).includes(s)
}

// ─────────────────────────────────────────────────────────
// Provider helpers
// ─────────────────────────────────────────────────────────

/**
 * Whether the backend has a client for this integration's provider. Only Jira
 * does for ticketing; Linear and Asana rows can exist from before the API began
 * refusing them, and they never create or sync anything. The API reports this
 * as `supported`; the provider check covers an API that predates the field.
 */
function isSupported(integration: Integration): boolean {
  return integration.supported ?? integration.provider === 'jira'
}

function getProjectKey(integration: Integration): string {
  const ticketing = getTicketingConfig(integration)
  const key = ticketing.project_key as string | undefined
  return key && key !== '' ? key : '-'
}

// ─────────────────────────────────────────────────────────
// Status badge
// ─────────────────────────────────────────────────────────

function StatusBadge({
  integration,
  status,
}: {
  integration: Integration
  status?: ConnectionStatus
}) {
  const { t } = useTranslation()
  if (!isSupported(integration)) {
    return (
      <Badge variant="outline">
        {t('ticketingIntegration.status.notSupported', 'Not supported')}
      </Badge>
    )
  }
  if (status) {
    const state = listState(status)
    return (
      <HealthStatus
        state={CONNECTION_STATE_HEALTH[state]}
        value={state}
        label={t(`ticketingIntegration.state.${state}`)}
      />
    )
  }
  return <IntegrationHealth status={integration.status} />
}

// ─────────────────────────────────────────────────────────
// Configure dialog (bidirectional sync toggle)
// ─────────────────────────────────────────────────────────

function getTicketingConfig(integration: Integration): Record<string, unknown> {
  const cfg = integration.config as Record<string, unknown> | undefined
  return (cfg?.ticketing as Record<string, unknown> | undefined) ?? {}
}

function ConfigureTicketingDialog({
  integration,
  open,
  onOpenChange,
}: {
  integration: Integration
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const [projectKey, setProjectKey] = useState<string>(
    (getTicketingConfig(integration).project_key as string) ?? ''
  )

  // Mapping config (severity→priority, issue type, default priority, outbound
  // status names). Read existing values so partial edits preserve the rest.
  const cfg = getTicketingConfig(integration)
  const sev0 = (cfg.severity_to_priority as Record<string, string> | undefined) ?? {}
  const out0 = (cfg.status_outbound as Record<string, string> | undefined) ?? {}
  const [issueTypes, setIssueTypes] = useState<IssueTypeChoices>(() => readIssueTypes(cfg))
  const [defaultPriority, setDefaultPriority] = useState<string>(
    (cfg.default_priority as string) ?? ''
  )
  const severityLabel = useSeverityLabel()
  const [sevPriority, setSevPriority] = useState<Record<string, string>>(() =>
    Object.fromEntries(SEVERITY_LEVELS.map((s) => [s, sev0[s] ?? '']))
  )
  const [statusOutbound, setStatusOutbound] = useState<Record<string, string>>({
    confirmed: out0.confirmed ?? '',
    in_progress: out0.in_progress ?? '',
    fix_applied: out0.fix_applied ?? '',
    resolved: out0.resolved ?? '',
  })

  // Inbound: arbitrary Jira status name → finding status (freeform rows).
  const in0 = (cfg.status_inbound as Record<string, string> | undefined) ?? {}
  const [statusInbound, setStatusInbound] = useState<Array<{ jira: string; finding: string }>>(
    Object.entries(in0).map(([jira, finding]) => ({ jira, finding }))
  )

  const { trigger: update, isMutating } = useUpdateIntegrationApi(integration.id)

  // Fetch the projects visible to this Jira integration for the picker. Only
  // meaningful while the dialog is open and the integration is connected;
  // failure (e.g. non-Cloud, bad creds) degrades to manual key entry.
  const canList = open && integration.status === 'connected'
  const { data: projectsData, isLoading: projectsLoading } = useJiraProjectsApi(
    canList,
    integration.id
  )
  const projects = projectsData?.projects ?? []

  async function handleSave() {
    try {
      // UpdateIntegration replaces config wholesale, so send the full object with
      // only the ticketing keys we own changed (preserve maps, routing, etc.).
      const existingConfig = (integration.config as Record<string, unknown>) ?? {}
      const existingTicketing = (existingConfig.ticketing as Record<string, unknown>) ?? {}
      // The inbound editor shows every existing key, so it is authoritative —
      // build the full map from the rows (drop blanks).
      const inMap = Object.fromEntries(
        statusInbound
          .map((r) => [r.jira.trim(), r.finding.trim()] as const)
          .filter(([j, f]) => j !== '' && f !== '')
      )
      // The single issue type of before is replaced by one per kind.
      const ticketingRest: Record<string, unknown> = { ...existingTicketing }
      delete ticketingRest.issue_type
      await update({
        config: {
          ...existingConfig,
          ticketing: {
            ...ticketingRest,
            project_key: projectKey.trim(),
            issue_types: issueTypesForSave(issueTypes),
            default_priority: defaultPriority.trim(),
            // Unshown keys (e.g. extra outbound statuses set elsewhere) are
            // kept; a shown field left blank removes its key, so clearing a
            // mapping is saved instead of silently dropped.
            severity_to_priority: mergeShownMapping(
              existingTicketing.severity_to_priority as Record<string, string> | undefined,
              sevPriority
            ),
            status_outbound: mergeShownMapping(
              existingTicketing.status_outbound as Record<string, string> | undefined,
              statusOutbound
            ),
            status_inbound: inMap,
          },
        },
      })
      toast.success(t('ticketingIntegration.configure.saved', 'Ticketing settings saved'))
      await mutate(
        (key) => typeof key === 'string' && key.startsWith('/api/v1/integrations'),
        undefined,
        { revalidate: true }
      )
      onOpenChange(false)
    } catch (error) {
      toast.error(
        getErrorMessage(
          error,
          t('ticketingIntegration.configure.saveFailed', 'Failed to save settings')
        )
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('ticketingIntegration.configure.title', 'Configure {name}', {
              name: integration.name,
            })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'settings.ticketing.configureDescription',
              'Control how {product} syncs with this tracker.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-4">
            {/* Default destination project */}
            <div className="space-y-2 rounded-lg border p-3">
              <Label htmlFor="default-project" className="font-medium">
                {t('ticketingIntegration.configure.defaultProject', 'Default project')}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t(
                  'ticketingIntegration.configure.defaultProjectHint',
                  "Where tickets land when a finding doesn't specify one and no routing rule matches."
                )}
              </p>
              {projects.length > 0 && (
                <Select value={projectKey || undefined} onValueChange={setProjectKey}>
                  <SelectTrigger id="default-project-picker">
                    <SelectValue
                      placeholder={t(
                        'ticketingIntegration.configure.pickProject',
                        'Pick a Jira project'
                      )}
                    />
                  </SelectTrigger>
                  <SelectContent>
                    {projects.map((p) => (
                      <SelectItem key={p.id} value={p.key}>
                        {p.key} — {p.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
              <Input
                id="default-project"
                value={projectKey}
                onChange={(e) => setProjectKey(e.target.value.toUpperCase())}
                placeholder={
                  projectsLoading
                    ? t('ticketingIntegration.configure.loadingProjects', 'Loading projects…')
                    : t('ticketingIntegration.configure.projectKeyExample', 'e.g. SEC')
                }
              />
              {projects.length === 0 && !projectsLoading && (
                <p className="text-muted-foreground text-xs">
                  {t(
                    'ticketingIntegration.configure.projectsListFailed',
                    "Couldn't list projects from Jira — enter the project key manually."
                  )}
                </p>
              )}
            </div>

            {/* Ticket defaults + severity→priority mapping */}
            <div className="space-y-3 rounded-lg border p-3">
              <Label className="font-medium">
                {t('ticketingIntegration.configure.defaultsMapping', 'Ticket defaults & mapping')}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t(
                  'settings.ticketing.defaultsDescription',
                  'Override how {product} fills new tickets. Leave blank to use the defaults.'
                )}
              </p>
              <Label className="text-xs">
                {t('ticketingIntegration.issueTypes.title', 'Issue types')}
              </Label>
              <IssueTypeMapping
                integrationId={integration.id}
                projectKey={projectKey}
                value={issueTypes}
                onChange={setIssueTypes}
                health={readTicketingHealth(integration.metadata)}
              />
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <Label htmlFor="default-priority" className="text-xs">
                    {t('ticketingIntegration.configure.defaultPriority', 'Default priority')}
                  </Label>
                  <Input
                    id="default-priority"
                    value={defaultPriority}
                    onChange={(e) => setDefaultPriority(e.target.value)}
                    placeholder="Medium"
                  />
                </div>
              </div>
              <Label className="text-xs">
                {t('ticketingIntegration.configure.severityToPriority', 'Severity → Jira priority')}
              </Label>
              <div className="grid grid-cols-2 gap-3">
                {SEVERITY_LEVELS.map((sev) => (
                  <div key={sev} className="space-y-1">
                    <Label htmlFor={`sev-${sev}`} className="text-muted-foreground text-xs">
                      {severityLabel(sev)}
                    </Label>
                    <Input
                      id={`sev-${sev}`}
                      value={sevPriority[sev]}
                      onChange={(e) => setSevPriority((p) => ({ ...p, [sev]: e.target.value }))}
                      placeholder={DEFAULT_JIRA_PRIORITY[sev]}
                    />
                  </div>
                ))}
              </div>
            </div>

            {/* Outbound status mapping (finding status → Jira status NAME) */}
            <div className="space-y-3 rounded-lg border p-3">
              <Label className="font-medium">
                {t('ticketingIntegration.configure.outboundNames', 'Outbound status names')}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t(
                  'ticketingIntegration.configure.outboundHint',
                  'When bidirectional sync moves a Jira issue, use these status names (match your Jira workflow). Blank = stock default.'
                )}
              </p>
              <div className="grid grid-cols-2 gap-3">
                {(
                  [
                    ['confirmed', 'To Do'],
                    ['in_progress', 'In Progress'],
                    ['fix_applied', 'Done'],
                    ['resolved', 'Done'],
                  ] as const
                ).map(([fs, ph]) => (
                  <div key={fs} className="space-y-1">
                    <Label htmlFor={`out-${fs}`} className="text-muted-foreground text-xs">
                      {t(`ticketingIntegration.findingStatus.${fs}`, fs.replace('_', ' '))}
                    </Label>
                    <Input
                      id={`out-${fs}`}
                      value={statusOutbound[fs]}
                      onChange={(e) => setStatusOutbound((p) => ({ ...p, [fs]: e.target.value }))}
                      placeholder={ph}
                    />
                  </div>
                ))}
              </div>
            </div>

            {/* Inbound status mapping (Jira status NAME → finding status) */}
            <div className="space-y-3 rounded-lg border p-3">
              <Label className="font-medium">
                {t('ticketingIntegration.configure.inboundMapping', 'Inbound status mapping')}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t(
                  'settings.ticketing.inboundHint',
                  'Only for custom Jira statuses: stock names (To Do, In Progress, Done) already map.'
                )}
              </p>
              {statusInbound.length === 0 && (
                <p className="text-muted-foreground text-xs italic">
                  {t(
                    'ticketingIntegration.configure.noCustomMappings',
                    'No custom mappings — stock defaults apply.'
                  )}
                </p>
              )}
              {statusInbound.map((row, i) => (
                <div key={i} className="flex items-center gap-2">
                  <Input
                    value={row.jira}
                    onChange={(e) =>
                      setStatusInbound((rows) =>
                        rows.map((r, j) => (j === i ? { ...r, jira: e.target.value } : r))
                      )
                    }
                    placeholder={t(
                      'ticketingIntegration.configure.jiraStatusPlaceholder',
                      'Jira status (e.g. Shipped)'
                    )}
                    className="flex-1"
                  />
                  <span className="text-muted-foreground text-xs">→</span>
                  <Select
                    value={row.finding || undefined}
                    onValueChange={(v) =>
                      setStatusInbound((rows) =>
                        rows.map((r, j) => (j === i ? { ...r, finding: v } : r))
                      )
                    }
                  >
                    <SelectTrigger className="w-40">
                      <SelectValue
                        placeholder={t(
                          'ticketingIntegration.configure.findingStatusPlaceholder',
                          'Finding status'
                        )}
                      />
                    </SelectTrigger>
                    <SelectContent>
                      {INBOUND_FINDING_STATUSES.map((s) => (
                        <SelectItem key={s} value={s}>
                          {t(`ticketingIntegration.findingStatus.${s}`, s.replace('_', ' '))}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {row.finding && !isInboundFindingStatus(row.finding) && (
                    <span className="text-destructive text-xs" role="alert">
                      {t(
                        'ticketingIntegration.configure.ticketCannotSet',
                        'A ticket cannot set {status}',
                        {
                          status: row.finding.replace('_', ' '),
                        }
                      )}
                    </span>
                  )}
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="shrink-0"
                    onClick={() => setStatusInbound((rows) => rows.filter((_, j) => j !== i))}
                    aria-label={t('ticketingIntegration.configure.removeMapping', 'Remove mapping')}
                  >
                    <X className="h-4 w-4" />
                  </Button>
                </div>
              ))}
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() =>
                  setStatusInbound((rows) => [...rows, { jira: '', finding: 'confirmed' }])
                }
              >
                <Plus className="h-4 w-4" />
                {t('ticketingIntegration.configure.addMapping', 'Add mapping')}
              </Button>
            </div>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            {t('ticketingIntegration.common.cancel', 'Cancel')}
          </Button>
          <Button type="button" onClick={handleSave} disabled={isMutating}>
            {isMutating
              ? t('ticketingIntegration.common.saving', 'Saving...')
              : t('ticketingIntegration.common.save', 'Save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ─────────────────────────────────────────────────────────
// Integration card
// ─────────────────────────────────────────────────────────

async function revalidateIntegrations() {
  await mutate(
    (key) => typeof key === 'string' && key.startsWith('/api/v1/integrations'),
    undefined,
    { revalidate: true }
  )
}

function TicketingRowActions({ integration }: { integration: Integration }) {
  const { t } = useTranslation()
  const [configOpen, setConfigOpen] = useState(false)
  const [routingOpen, setRoutingOpen] = useState(false)
  const [webhookOpen, setWebhookOpen] = useState(false)
  const [changesOpen, setChangesOpen] = useState(false)
  const [policyOpen, setPolicyOpen] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  const [tokenOpen, setTokenOpen] = useState(false)
  // "Disconnect and keep history"; linkCount is set when a delete was refused
  // because the connection still links tracker issues.
  const [disconnectOpen, setDisconnectOpen] = useState(false)
  const [linkCount, setLinkCount] = useState<number | null>(null)

  const { trigger: syncNow, isMutating: isSyncing } = useSyncIntegrationApi(integration.id)
  // A sync creates and updates tickets in the tracker: ask first.
  const [syncOpen, setSyncOpen] = useState(false)
  const { trigger: testNow, isMutating: isTesting } = useTestIntegrationApi(integration.id)
  const { trigger: deleteNow, isMutating: isDeleting } = useDeleteIntegrationApi(integration.id)
  const { trigger: disconnectNow, isMutating: isDisconnecting } = useDisconnectIntegrationApi(
    integration.id
  )
  const disconnected = disconnectedAt(integration) !== null

  const supported = isSupported(integration)
  // The fix a failed test calls for ("Add API token"), first in the menu.
  const problem =
    integration.status === 'error'
      ? connectionProblem(
          integration,
          t,
          t('ticketingIntegration.actions.couldNotConnect', '{name} could not connect', {
            name: integration.name,
          })
        )
      : undefined

  // A connection is only used once a test has marked it connected, so a
  // pending or failed one needs a way to be (re)tested.
  async function handleTest() {
    try {
      const result = await testNow()
      if (result?.status === 'connected') {
        toast.success(
          t('ticketingIntegration.actions.connected', '{name} is connected', {
            name: integration.name,
          })
        )
      } else {
        toast.error(
          connectionProblem(
            result ?? undefined,
            t,
            t('ticketingIntegration.actions.couldNotConnect', '{name} could not connect', {
              name: integration.name,
            })
          ).message
        )
      }
      await revalidateIntegrations()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('ticketingIntegration.actions.testFailed', 'Failed to test the connection')
        )
      )
    }
  }

  async function handleDelete() {
    try {
      await deleteNow()
      toast.success(
        t('ticketingIntegration.actions.deleted', '{name} deleted', { name: integration.name })
      )
      setDeleteOpen(false)
      await revalidateIntegrations()
    } catch (err) {
      // Deleting would lose the issue links: offer the action that keeps them.
      if (err instanceof ApiClientError && err.code === 'INTEGRATION_HAS_TICKET_LINKS') {
        const n = Number(err.details?.ticket_links)
        setLinkCount(Number.isFinite(n) ? n : null)
        setDeleteOpen(false)
        setDisconnectOpen(true)
        return
      }
      toast.error(
        getErrorMessage(
          err,
          t('ticketingIntegration.actions.deleteFailed', 'Failed to delete the connection')
        )
      )
    }
  }

  async function handleDisconnect() {
    try {
      await disconnectNow()
      toast.success(
        t(
          'ticketingIntegration.actions.disconnected',
          '{name} disconnected. Its issue links are kept.',
          {
            name: integration.name,
          }
        )
      )
      setDisconnectOpen(false)
      await revalidateIntegrations()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('ticketingIntegration.actions.disconnectFailed', 'Could not disconnect the connection')
        )
      )
    }
  }

  const disconnectAction = {
    label: t('ticketingIntegration.actions.disconnect', 'Disconnect and keep history'),
    icon: Unplug,
    onClick: () => {
      setLinkCount(null)
      setDisconnectOpen(true)
    },
    separatorBefore: true,
    route: 'POST /api/v1/integrations/{id}/disconnect' as const,
  }

  const deleteAction = {
    label: t('ticketingIntegration.actions.delete', 'Delete'),
    icon: Trash2,
    onClick: () => setDeleteOpen(true),
    destructive: true,
    separatorBefore: true,
    route: 'DELETE /api/v1/integrations/{id}' as const,
  }

  async function handleSync() {
    try {
      await syncNow()
      toast.success(
        t('ticketingIntegration.actions.syncTriggered', '{name} sync triggered', {
          name: integration.name,
        })
      )
      await revalidateIntegrations()
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketingIntegration.actions.syncFailed', 'Failed to trigger sync'))
      )
    }
  }

  const jiraReady =
    supported && integration.provider === 'jira' && integration.status === 'connected'

  const confirmDelete = (
    <>
      <ConfirmDialog
        open={syncOpen}
        onOpenChange={setSyncOpen}
        title={t('confirm.ticketing.syncTitle', undefined, { name: integration.name })}
        desc={t('confirm.ticketing.syncDesc')}
        confirmText={t('confirm.ticketing.syncBtn')}
        handleConfirm={async () => {
          setSyncOpen(false)
          await handleSync()
        }}
      />
      <ConfirmDialog
        open={deleteOpen}
        onOpenChange={setDeleteOpen}
        title={t('confirm.ticketing.deleteTitle', 'Delete the ticketing connection "{name}"?', {
          name: integration.name,
        })}
        desc={t(
          'confirm.ticketing.deleteDesc',
          'Its settings are deleted and findings no longer sync with it. Tickets already in the tracker are not deleted. This cannot be undone.'
        )}
        confirmText={t('confirm.ticketing.deleteBtn')}
        destructive
        typeToConfirm={confirmName(integration.name, integration.id)}
        isLoading={isDeleting}
        handleConfirm={() => void handleDelete()}
      />
      <ConfirmDialog
        open={disconnectOpen}
        onOpenChange={setDisconnectOpen}
        title={t('confirm.ticketing.disconnectTitle', 'Disconnect "{name}" and keep its history?', {
          name: integration.name,
        })}
        desc={
          linkCount !== null
            ? t(
                'confirm.ticketing.disconnectDescLinked',
                'It still links {count} tracker issues, so disconnect instead of delete: syncing stops, secrets are removed, and the links stay.',
                { count: linkCount }
              )
            : t(
                'confirm.ticketing.disconnectDesc',
                'Syncing stops, the saved token and webhook secret are removed, and issue links stay on their findings.'
              )
        }
        confirmText={t('confirm.ticketing.disconnectBtn', 'Disconnect')}
        isLoading={isDisconnecting}
        handleConfirm={() => void handleDisconnect()}
      />
    </>
  )

  // No client exists for this provider: nothing to sync, test or configure.
  // Say so and offer the only useful action.
  if (!supported) {
    return (
      <>
        <DataTableRowActions
          title={integration.name}
          label={t('common.rowActions.actionsFor', 'Actions for {name}', {
            name: integration.name,
          })}
          actions={[{ ...deleteAction, separatorBefore: false }]}
        />
        {confirmDelete}
      </>
    )
  }

  return (
    <>
      <DataTableRowActions
        title={integration.name}
        label={t('common.rowActions.actionsFor', 'Actions for {name}', { name: integration.name })}
        actions={[
          ...(integration.provider === 'jira'
            ? [
                {
                  label:
                    problem?.actionLabel ??
                    t('ticketingIntegration.token.action', 'Update API token'),
                  icon: KeyRound,
                  onClick: () => setTokenOpen(true),
                  route: 'PUT /api/v1/integrations/{id}' as const,
                },
              ]
            : []),
          ...(integration.status !== 'connected'
            ? [
                {
                  label: isTesting
                    ? t('ticketingIntegration.actions.testing', 'Testing…')
                    : t('ticketingIntegration.actions.testConnection', 'Test connection'),
                  icon: PlugZap,
                  onClick: () => void handleTest(),
                  disabled: isTesting,
                  disabledReason: isTesting
                    ? t('ticketingIntegration.actions.testBusy', 'Test in progress')
                    : undefined,
                  route: 'POST /api/v1/integrations/{id}/test' as const,
                },
              ]
            : []),
          ...(integration.status === 'connected'
            ? [
                {
                  label: isSyncing
                    ? t('ticketingIntegration.actions.syncing', 'Syncing…')
                    : t('ticketingIntegration.actions.syncNow', 'Sync now'),
                  icon: RefreshCw,
                  onClick: () => setSyncOpen(true),
                  disabled: isSyncing,
                  disabledReason: isSyncing
                    ? t('ticketingIntegration.actions.syncBusy', 'Sync in progress')
                    : undefined,
                  route: 'POST /api/v1/integrations/{id}/sync' as const,
                },
              ]
            : []),
          {
            label: t('ticketingIntegration.actions.routingRules', 'Routing rules'),
            icon: Route,
            onClick: () => setRoutingOpen(true),
            disabled: !jiraReady,
            disabledReason: !jiraReady
              ? t('ticketingIntegration.actions.needsJira', 'Needs a connected Jira integration')
              : undefined,
            route: 'PUT /api/v1/integrations/{id}' as const,
          },
          {
            label: t('ticketingIntegration.actions.configure', 'Configure'),
            icon: Settings,
            onClick: () => setConfigOpen(true),
            disabled: !jiraReady,
            disabledReason: !jiraReady
              ? t('ticketingIntegration.actions.needsJira', 'Needs a connected Jira integration')
              : undefined,
            route: 'PUT /api/v1/integrations/{id}' as const,
          },
          {
            label: t('ticketPolicy.action', 'When to create issues'),
            icon: SlidersHorizontal,
            onClick: () => setPolicyOpen(true),
            disabled: !jiraReady,
            disabledReason: !jiraReady
              ? t('ticketingIntegration.actions.needsJira', 'Needs a connected Jira integration')
              : undefined,
            route: 'PUT /api/v1/integrations/{id}/ticket-create-policy' as const,
          },
          ...(integration.provider === 'jira'
            ? [
                {
                  label: t('ticketingIntegration.outbound.title'),
                  icon: ArrowUpRight,
                  onClick: () => setChangesOpen(true),
                  route: 'PUT /api/v1/integrations/{id}/ticket-sync' as const,
                },
                {
                  label: t('settings.jiraWebhook.action', 'Inbound webhook'),
                  icon: Webhook,
                  onClick: () => setWebhookOpen(true),
                  route: 'POST /api/v1/integrations/{id}/jira-webhook/secret/rotate' as const,
                },
              ]
            : []),
          ...(integration.provider === 'jira' && !disconnected ? [disconnectAction] : []),
          { ...deleteAction, separatorBefore: integration.provider !== 'jira' || disconnected },
        ]}
      />
      {confirmDelete}

      {/* Mount-on-open so each dialog re-seeds its useState from the freshly
          revalidated `integration` prop every time it opens (otherwise the
          always-mounted form keeps stale values after a save) — and so the two
          dialogs never build their config payload from a stale prop. */}
      {integration.provider === 'jira' && tokenOpen && (
        <UpdateJiraTokenDialog
          integration={integration}
          open={tokenOpen}
          onOpenChange={setTokenOpen}
        />
      )}
      {integration.provider === 'jira' && configOpen && (
        <ConfigureTicketingDialog
          integration={integration}
          open={configOpen}
          onOpenChange={setConfigOpen}
        />
      )}
      {integration.provider === 'jira' && changesOpen && (
        <TicketChangesDialog
          integration={integration}
          open={changesOpen}
          onOpenChange={setChangesOpen}
        />
      )}
      {integration.provider === 'jira' && webhookOpen && (
        <JiraWebhookDialog
          integration={integration}
          open={webhookOpen}
          onOpenChange={setWebhookOpen}
        />
      )}
      {integration.provider === 'jira' && policyOpen && (
        <TicketCreatePolicyDialog
          integration={integration}
          open={policyOpen}
          onOpenChange={setPolicyOpen}
        />
      )}
      {integration.provider === 'jira' && routingOpen && (
        <RoutingRulesDialog
          integration={integration}
          open={routingOpen}
          onOpenChange={setRoutingOpen}
        />
      )}
    </>
  )
}

function useColumns(
  profilesOf: (integrationId: string) => MappingProfile[],
  statusOf: Map<string, ConnectionStatus>
): ColumnDef<Integration>[] {
  const { t } = useTranslation()
  return useMemo<ColumnDef<Integration>[]>(
    () => [
      {
        accessorKey: 'name',
        header: t('ticketMapping.connection.columnConnection', 'Connection'),
        cell: ({ row }) => (
          <StackedCell
            primary={row.original.name}
            secondary={
              isSupported(row.original)
                ? (connectionCause(statusOf.get(row.original.id), t) ??
                  (row.original.status === 'error'
                    ? connectionProblem(
                        row.original,
                        t,
                        t(
                          'ticketingIntegration.actions.couldNotConnect',
                          '{name} could not connect',
                          {
                            name: row.original.name,
                          }
                        )
                      ).message
                    : row.original.description))
                : t(
                    'ticketingIntegration.unsupportedNote',
                    'This provider has no client yet, so this connection does nothing.'
                  )
            }
            truncate
          />
        ),
      },
      {
        accessorKey: 'status',
        // The row's state: a phone card shows it on its title line.
        meta: { kind: 'status' },
        header: t('ticketMapping.connection.columnState', 'State'),
        cell: ({ row }) => (
          <StatusBadge integration={row.original} status={statusOf.get(row.original.id)} />
        ),
      },
      {
        id: 'project',
        header: t('ticketMapping.connection.columnProject', 'Project'),
        accessorFn: (i) => getProjectKey(i),
        meta: { dropOrder: 1 },
        cell: ({ getValue }) => <span className="text-sm">{getValue<string>()}</span>,
      },
      {
        id: 'mapping',
        header: t('ticketMapping.connection.columnMapping', 'Mapping'),
        enableSorting: false,
        cell: ({ row }) =>
          isSupported(row.original) ? (
            <span className="text-sm">
              <MappingSummary profiles={profilesOf(row.original.id)} />
            </span>
          ) : (
            <EmptyCell />
          ),
      },
      {
        id: 'actions',
        enableSorting: false,
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-2">
            {isSupported(row.original) && (
              <FieldMappingButton
                integration={row.original}
                profiles={profilesOf(row.original.id)}
              />
            )}
            <TicketingRowActions integration={row.original} />
          </div>
        ),
      },
    ],
    [t, profilesOf, statusOf]
  )
}

// ─────────────────────────────────────────────────────────
// Connect Jira dialog
// ─────────────────────────────────────────────────────────

interface ConnectJiraDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onSuccess: () => void
}

function ConnectJiraDialog({ open, onOpenChange, onSuccess }: ConnectJiraDialogProps) {
  const { t } = useTranslation()
  const [name, setName] = useState('Jira Cloud')
  const [baseUrl, setBaseUrl] = useState('')
  const [email, setEmail] = useState('')
  const [apiToken, setApiToken] = useState('')
  const [projectKey, setProjectKey] = useState('')

  const { trigger: createIntegration, isMutating } = useCreateIntegrationApi()
  // What is missing or wrong, under each field, all at once. The browser's
  // own validation bubble is off (noValidate): it is English whatever the
  // language and shows one field at a time.
  const [errors, setErrors] = useState<
    Partial<Record<'name' | 'baseUrl' | 'email' | 'token', string>>
  >({})
  const clear = (field: keyof typeof errors) => setErrors((e) => ({ ...e, [field]: undefined }))

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    // Jira Cloud REST auth is basic-auth with the account email + API token.
    // Without the email the backend cannot build a client and the integration
    // is silently skipped, so require it and ship both fields together.
    const found: typeof errors = {}
    if (!name.trim()) found.name = t('ticketingIntegration.connect.nameRequired')
    if (!baseUrl.trim()) found.baseUrl = t('ticketingIntegration.connect.baseUrlRequired')
    else if (!/^https?:\/\/\S+$/i.test(baseUrl.trim()))
      found.baseUrl = t('ticketingIntegration.connect.baseUrlInvalid')
    if (!email.trim()) found.email = t('ticketingIntegration.connect.emailRequired')
    else if (!/^\S+@\S+\.\S+$/.test(email.trim()))
      found.email = t('ticketingIntegration.connect.emailInvalid')
    if (!apiToken.trim()) found.token = t('ticketingIntegration.connect.tokenRequired')
    setErrors(found)
    if (Object.keys(found).length > 0) {
      focusFirstInvalid(document.querySelector('[role="dialog"]'))
      return
    }
    try {
      // Pack email + token as JSON so both travel encrypted in the
      // credentials field.
      const credentials = JSON.stringify({ email, api_token: apiToken })
      // Store the default project under config.ticketing.project_key — the shape
      // the backend reads (ParseMappingConfig). It used to be stuffed into
      // `description`, which the backend never looks at, so it had no effect.
      const trimmedKey = projectKey.trim()
      // Jira is the only ticketing provider with a client. Linear and Asana
      // used to be offered here; the API accepted them and they did nothing.
      const created = await createIntegration({
        name,
        category: 'ticketing',
        provider: 'jira',
        auth_type: 'token',
        credentials,
        base_url: baseUrl,
        config: trimmedKey ? { ticketing: { project_key: trimmedKey } } : undefined,
      })
      // The API tests the credentials on create; only a connected integration
      // is used for tickets, so report the real outcome.
      if (created?.status === 'connected') {
        toast.success(t('ticketingIntegration.connect.connected', '{name} connected', { name }))
      } else {
        toast.error(
          created?.status_code || created?.status_message
            ? t(
                'ticketingIntegration.connect.savedNotConnectedWithReason',
                '{name} was saved but could not connect: {reason}',
                {
                  name,
                  reason: connectionProblem(created, t, t('errors.INTEGRATION_TEST_FAILED'))
                    .message,
                }
              )
            : t(
                'ticketingIntegration.connect.savedNotConnected',
                '{name} was saved but could not connect',
                { name }
              )
        )
      }
      onSuccess()
      onOpenChange(false)
      // Reset form
      setName('Jira Cloud')
      setBaseUrl('')
      setEmail('')
      setApiToken('')
      setProjectKey('')
    } catch (err) {
      toast.error(
        getErrorMessage(err, t('ticketingIntegration.connect.failed', 'Failed to connect Jira'))
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('ticketingIntegration.connect.title', 'Connect Jira')}</DialogTitle>
          <DialogDescription>
            {t(
              'ticketingIntegration.connect.description',
              'Create and track remediation tickets in Jira Cloud. For GitHub Issues, use your GitHub source control connection.'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogForm onSubmit={handleSubmit} noValidate>
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="conn-name">
                {t('ticketingIntegration.connect.connectionName', 'Connection name')}
              </Label>
              <Input
                id="conn-name"
                value={name}
                onChange={(e) => {
                  setName(e.target.value)
                  clear('name')
                }}
                {...fieldErrorProps('conn-name', errors.name).control}
                placeholder={t(
                  'ticketingIntegration.connect.namePlaceholder',
                  'e.g. Security Remediation Board'
                )}
              />
              <FieldError {...fieldErrorProps('conn-name', errors.name).message} />
            </div>

            <div className="space-y-2">
              <Label htmlFor="base-url">
                {t('ticketingIntegration.connect.baseUrl', 'Jira base URL')}
              </Label>
              <Input
                id="base-url"
                value={baseUrl}
                onChange={(e) => {
                  setBaseUrl(e.target.value)
                  clear('baseUrl')
                }}
                {...fieldErrorProps('base-url', errors.baseUrl).control}
                placeholder="https://yourorg.atlassian.net"
                type="url"
              />
              <FieldError {...fieldErrorProps('base-url', errors.baseUrl).message} />
            </div>

            <div className="space-y-2">
              <Label htmlFor="jira-email">
                {t('ticketingIntegration.connect.email', 'Atlassian account email')}
              </Label>
              <Input
                id="jira-email"
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value)
                  clear('email')
                }}
                {...fieldErrorProps('jira-email', errors.email).control}
                placeholder="you@yourorg.com"
                type="email"
              />
              <FieldError {...fieldErrorProps('jira-email', errors.email).message} />
              <p className="text-muted-foreground text-xs">
                {t(
                  'settings.ticketing.emailHint',
                  'The email of the Atlassian account that owns the API token.'
                )}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="project-key">
                {t(
                  'ticketingIntegration.connect.projectKeyOptional',
                  'Default project key (optional)'
                )}
              </Label>
              <Input
                id="project-key"
                value={projectKey}
                onChange={(e) => setProjectKey(e.target.value.toUpperCase())}
                placeholder={t('ticketingIntegration.configure.projectKeyExample', 'e.g. SEC')}
              />
              <p className="text-muted-foreground text-xs">
                {t(
                  'ticketingIntegration.connect.projectKeyHint',
                  'Where tickets land by default. After connecting you can pick it from your Jira projects under Configure.'
                )}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="api-token">
                {t('ticketingIntegration.connect.apiToken', 'API token')}
              </Label>
              <Input
                id="api-token"
                value={apiToken}
                onChange={(e) => {
                  setApiToken(e.target.value)
                  clear('token')
                }}
                {...fieldErrorProps('api-token', errors.token).control}
                type="password"
                placeholder={t(
                  'ticketingIntegration.connect.tokenPlaceholder',
                  'Paste your API token'
                )}
              />
              <FieldError {...fieldErrorProps('api-token', errors.token).message} />
              <p className="text-muted-foreground text-xs">
                {t(
                  'ticketingIntegration.connect.tokenHint',
                  'Generate from Atlassian account settings under Security.'
                )}
              </p>
            </div>
          </DialogBody>

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('ticketingIntegration.common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={isMutating}>
              {isMutating
                ? t('ticketingIntegration.connect.connecting', 'Connecting...')
                : t('ticketingIntegration.connect.connect', 'Connect')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

/**
 * Enter the Jira account email and API token again, then test: the fix for a
 * connection without credentials, with unreadable ones, or with ones the
 * service refused. The token is sent once, encrypted at rest, never shown.
 */
function UpdateJiraTokenDialog({
  integration,
  open,
  onOpenChange,
}: {
  integration: Integration
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const [email, setEmail] = useState('')
  const [apiToken, setApiToken] = useState('')
  const { trigger: update, isMutating: isSaving } = useUpdateIntegrationApi(integration.id)
  const { trigger: testNow, isMutating: isTesting } = useTestIntegrationApi(integration.id)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!email.trim() || !apiToken.trim()) return
    try {
      await update({
        credentials: JSON.stringify({ email: email.trim(), api_token: apiToken.trim() }),
      })
      const result = await testNow()
      if (result?.status === 'connected') {
        toast.success(
          t('ticketingIntegration.actions.connected', '{name} is connected', {
            name: integration.name,
          })
        )
        onOpenChange(false)
      } else {
        toast.error(
          connectionProblem(
            result ?? undefined,
            t,
            t('ticketingIntegration.actions.couldNotConnect', '{name} could not connect', {
              name: integration.name,
            })
          ).message
        )
      }
      await revalidateIntegrations()
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('ticketingIntegration.token.failed', 'Could not save the API token.')
        )
      )
    }
  }

  const busy = isSaving || isTesting
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>
            {t('ticketingIntegration.token.title', 'API token for {name}', {
              name: integration.name,
            })}
          </DialogTitle>
          <DialogDescription>
            {t(
              'ticketingIntegration.token.description',
              'Enter the Atlassian account email and an API token. The connection is tested when you save.'
            )}
          </DialogDescription>
        </DialogHeader>
        <DialogForm onSubmit={handleSubmit}>
          <DialogBody className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="token-email">
                {t('ticketingIntegration.connect.email', 'Atlassian account email')}
              </Label>
              <Input
                id="token-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                autoComplete="off"
                required
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="token-value">
                {t('ticketingIntegration.connect.apiToken', 'API token')}
              </Label>
              <Input
                id="token-value"
                type="password"
                value={apiToken}
                onChange={(e) => setApiToken(e.target.value)}
                autoComplete="off"
                required
              />
              <p className="text-muted-foreground text-xs">
                {t(
                  'ticketingIntegration.connect.tokenHint',
                  'Generate from Atlassian account settings under Security.'
                )}
              </p>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t('ticketingIntegration.common.cancel', 'Cancel')}
            </Button>
            <Button type="submit" disabled={busy || !email.trim() || !apiToken.trim()}>
              {busy
                ? t('ticketingIntegration.token.saving', 'Saving and testing…')
                : t('ticketingIntegration.token.save', 'Save and test')}
            </Button>
          </DialogFooter>
        </DialogForm>
      </DialogContent>
    </Dialog>
  )
}

// ─────────────────────────────────────────────────────────
// Skeletons & empty state
// ─────────────────────────────────────────────────────────

// ─────────────────────────────────────────────────────────
// Page
// ─────────────────────────────────────────────────────────

export default function TicketingIntegrationPage() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const params = useSearchParams()
  const { data: statusData } = useTicketingStatusList()
  const statusOf = useMemo(
    () => new Map((statusData?.connections ?? []).map((c) => [c.integration_id, c])),
    [statusData]
  )
  const [dialogOpen, setDialogOpen] = useState(false)

  const {
    data: integrationsData,
    error,
    isLoading,
    mutate: reloadIntegrations,
  } = useAllIntegrationsApi({ category: 'ticketing' })

  const connections = integrationsData?.data ?? []

  // Mappings per connection: all pages, so none is cut in silence.
  const { data: allProfiles } = useAllMappingProfiles()
  const profilesByConnection = useMemo(() => {
    const m = new Map<string, MappingProfile[]>()
    for (const p of allProfiles ?? []) {
      const list = m.get(p.integration_id)
      if (list) list.push(p)
      else m.set(p.integration_id, [p])
    }
    return m
  }, [allProfiles])
  const profilesOf = useMemo(
    () => (id: string) => profilesByConnection.get(id) ?? [],
    [profilesByConnection]
  )
  const columns = useColumns(profilesOf, statusOf)

  // A link from the old mapping list (?new=1&integration=&kind=&project=&type=):
  // only a person who may create mappings gets the dialog.
  const preset = can(Permission.IntegrationsManage) ? presetFromParams(params) : undefined
  const [createOpen, setCreateOpen] = useState(Boolean(preset))

  // The shared strip groups; an unsupported row does nothing, so it needs
  // attention rather than counting as pending.
  const groupOf = (c: (typeof connections)[number]): IntegrationStatusGroup | null =>
    !isSupported(c) || needsAttention(statusOf.get(c.id))
      ? 'attention'
      : integrationStatusGroup(c.status)

  const connectButton = (
    <Can route="POST /api/v1/integrations">
      <Button size="sm" onClick={() => setDialogOpen(true)}>
        <Plus className="h-4 w-4" />
        {t('ticketingIntegration.connect.title', 'Connect Jira')}
      </Button>
    </Can>
  )

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('ticketingIntegration.page.title', 'Ticketing')}
          description={t(
            'ticketingIntegration.page.description',
            'Connect ticketing systems to create and track remediation tickets automatically.'
          )}
        >
          {/* The create button stays in the header; the empty state only explains. */}
          {connectButton}
        </PageHeader>

        <PageStack id="field-mapping" className="scroll-mt-20">
          <IntegrationList
            rows={connections}
            isLoading={isLoading}
            error={error}
            onRetry={() => void reloadIntegrations()}
            errorTitle={t('ticketingIntegration.page.errorTitle', 'ticketing connections')}
            groupOf={groupOf}
            empty={{
              icon: Ticket,
              title: t('ticketingIntegration.page.emptyTitle', 'No ticketing systems connected'),
              description: t(
                'ticketingIntegration.page.emptyDescription',
                'Connect a ticketing system to automatically create and track remediation tickets.'
              ),
            }}
          >
            {(visible) => (
              <DataTable
                columns={columns}
                data={visible}
                getRowId={(c) => c.id}
                searchPlaceholder={t(
                  'ticketingIntegration.page.searchPlaceholder',
                  'Search connections…'
                )}
                showSelectionCount={false}
                pinActions
              />
            )}
          </IntegrationList>
        </PageStack>

        {preset && createOpen && (
          <CreateMappingDialog open onOpenChange={setCreateOpen} initial={preset} />
        )}

        <Can route="PUT /api/v1/integrations/{id}/ticket-sync">
          <JiraChangesSection
            integrations={connections.filter((c) => disconnectedAt(c) === null)}
          />
        </Can>

        <ConnectJiraDialog
          open={dialogOpen}
          onOpenChange={setDialogOpen}
          onSuccess={() => reloadIntegrations()}
        />
      </PageStack>
    </Main>
  )
}
