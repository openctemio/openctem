'use client'

import { IntegrationHealth } from '@/features/integrations/components/integration-health'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import { Main } from '@/components/layout'
import type { ColumnDef } from '@tanstack/react-table'
import { PageHeader, DataTable, StackedCell, PageStack } from '@/features/shared'
import Link from '@/components/link'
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
import { Ticket, Plus } from 'lucide-react'
import {
  FieldError,
  fieldErrorProps,
  focusFirstInvalid,
} from '@/features/shared/components/forms/field-error'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { getErrorMessage } from '@/lib/api/error-handler'
import { connectionProblem } from '@/features/integrations/lib/connection-status'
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
import {
  useAllIntegrationsApi,
  useCreateIntegrationApi,
} from '@/features/integrations/api/use-integrations-api'
import { disconnectedAt } from '@/features/integrations/lib/connection-status'
import type { Integration } from '@/features/integrations/types/integration.types'
import { toast } from 'sonner'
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
import { TicketingRowActions } from '@/features/integrations/components/ticketing-row-actions'
import { getTicketingConfig, isSupported } from '@/features/integrations/lib/ticketing-connection'

// ─────────────────────────────────────────────────────────
// Provider helpers
// ─────────────────────────────────────────────────────────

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
// Integration card
// ─────────────────────────────────────────────────────────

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
            primary={
              isSupported(row.original) ? (
                <Link
                  href={`/settings/integrations/ticketing/${encodeURIComponent(row.original.id)}`}
                  className="hover:underline"
                >
                  {row.original.name}
                </Link>
              ) : (
                row.original.name
              )
            }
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
