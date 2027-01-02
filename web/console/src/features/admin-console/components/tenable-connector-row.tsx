'use client'

import { useId, useState } from 'react'
import { toast } from 'sonner'
import { AlertTriangle, Check, Loader2, Plug } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { CodeBlock } from '@/features/shared/components/code-block'
import { ErrorState } from '@/features/shared/components/error-state'
import { ListSearch } from '@/features/shared/components/list-search'
import { useSearchQuery } from '@/hooks/use-search-query'
import { copyToClipboard } from '@/lib/clipboard'
import { isSecondApprovalNeeded } from '@console/lib/admin-api/second-approval'
import { useOrganizations } from '../api/use-admin-organizations'
import { saveTenableConnector, useTenableConnector } from '../api/use-platform-settings'
import type { TenableConnectorSetting } from '../types'
import { handleSaveConflict } from './console-setting-parts'

const INSTALL_COMMAND = './install.sh --tenable-connector'
const CHOSEN_COMMAND = './tenable-connector.sh'
const LOST_COMMANDS = `docker compose up -d tenable-connector
docker compose logs --tail 100 tenable-connector`

const NOBODY = 'none'

/**
 * Who uses this platform's Tenable.sc connector (Platform sensors). It serves
 * the one organization a platform owner names here: naming it lets that
 * organization's integration managers reach hosts on the platform's network
 * through the connector. Others who may read the page see the state only.
 */
export function TenableConnectorRow({ canEdit }: { canEdit: boolean }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useTenableConnector()
  const [open, setOpen] = useState(false)
  const [help, setHelp] = useState(false)
  const title = t('admin.tenableConnector.title', 'Tenable.sc connector')

  if (error) {
    return <ErrorState title={title} error={error} onRetry={() => void mutate()} />
  }
  if (isLoading || !data) return <Skeleton className="h-16 w-full" />

  const name = (data.organization ?? data.previous)?.name ?? ''
  const copy = async (command: string) => {
    if (await copyToClipboard(command)) {
      toast.success(t('admin.tenableConnector.copied', 'Command copied'))
    }
  }

  const text = {
    not_installed: t(
      'admin.tenableConnector.notInstalled',
      'No connector has reported to this server yet.'
    ),
    not_chosen: t('admin.tenableConnector.notChosen', 'No organization uses it.'),
    previously_used: t(
      'admin.tenableConnector.previouslyUsed',
      '{name} used it before. It is off.',
      { name }
    ),
    waiting_connector: t(
      'admin.tenableConnector.waiting',
      'Run this command on the server to finish.'
    ),
    running: t(
      'admin.tenableConnector.runs',
      'Runs on this server, for the one organization you choose.'
    ),
    lost_connection: t('admin.tenableConnector.lost', 'Connection lost'),
    organization_suspended: t(
      'admin.tenableConnector.suspended',
      '{name} is suspended. The connector stops with it.',
      { name }
    ),
    organization_deleted: t(
      'admin.tenableConnector.deleted',
      'The chosen organization no longer exists.'
    ),
  }[data.state]

  const choose = (label: string, variant: 'default' | 'outline' | 'ghost' = 'outline') => (
    <Button size="sm" variant={variant} onClick={() => setOpen(true)}>
      {label}
    </Button>
  )
  const change = () => choose(t('admin.tenableConnector.change', 'Change'))
  const pick = () => choose(t('admin.tenableConnector.choose', 'Choose organization'))

  const actions = {
    // Also what an installer that could not pick among several organizations
    // leaves behind; its next run takes the choice stored here.
    not_installed: (
      <>
        {choose(t('admin.tenableConnector.choose', 'Choose organization'), 'ghost')}
        <Button size="sm" variant="outline" onClick={() => void copy(INSTALL_COMMAND)}>
          {t('admin.tenableConnector.copyInstall', 'Copy install command')}
        </Button>
      </>
    ),
    not_chosen: pick(),
    previously_used: choose(t('admin.tenableConnector.turnOn', 'Turn back on')),
    // A wrong choice must not wait for the command to be run to be undone.
    waiting_connector: (
      <>
        {choose(t('admin.tenableConnector.change', 'Change'), 'ghost')}
        <Button size="sm" variant="outline" onClick={() => void copy(CHOSEN_COMMAND)}>
          {t('admin.tenableConnector.copyCommand', 'Copy command')}
        </Button>
      </>
    ),
    running: change(),
    lost_connection: (
      <>
        {choose(t('admin.tenableConnector.change', 'Change'), 'ghost')}
        <Button size="sm" variant="outline" aria-expanded={help} onClick={() => setHelp(!help)}>
          {t('admin.tenableConnector.howToFix', 'How to fix')}
        </Button>
      </>
    ),
    organization_suspended: change(),
    organization_deleted: pick(),
  }[data.state]

  const command =
    data.state === 'waiting_connector'
      ? CHOSEN_COMMAND
      : data.state === 'not_installed'
        ? INSTALL_COMMAND
        : data.state === 'lost_connection' && help
          ? LOST_COMMANDS
          : null

  return (
    <section className="bg-card space-y-3 rounded-lg border p-4" aria-label={title}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-3">
        <div className="flex min-w-0 flex-1 basis-56 items-start gap-3">
          <Plug className="text-muted-foreground mt-0.5 size-4 shrink-0" aria-hidden />
          <div className="min-w-0">
            <p className="text-body font-medium">{title}</p>
            <p className="text-muted-foreground text-body">{text}</p>
          </div>
        </div>
        {(data.state === 'running' || data.state === 'lost_connection') && (
          <div className="text-body min-w-0 sm:text-end">
            <p className="font-medium break-words">{name}</p>
            {data.state === 'running' && (
              <p className="text-success flex items-center gap-1 sm:justify-end">
                <Check className="size-3.5" aria-hidden />
                {t('admin.tenableConnector.online', 'Online')}
              </p>
            )}
          </div>
        )}
        {canEdit && <div className="ms-auto flex shrink-0 flex-wrap gap-2">{actions}</div>}
      </div>
      {command && canEdit && (
        <CodeBlock command className="bg-muted text-code rounded-md p-3">
          {command}
        </CodeBlock>
      )}
      {/* The server cannot say whether the connector is installed here. */}
      {data.state === 'waiting_connector' && canEdit && (
        <p className="text-muted-foreground text-cap break-words">
          {t('admin.tenableConnector.orInstall', 'Not installed yet? Run {command} instead.', {
            command: INSTALL_COMMAND,
          })}
        </p>
      )}
      {open && (
        <ChooseDialog data={data} onClose={() => setOpen(false)} onSaved={() => void mutate()} />
      )}
    </section>
  )
}

/**
 * One organization, or none. The console's step-up dialog asks for a fresh
 * code when the save needs it, and the approval dialog takes over when another
 * platform owner has to agree.
 */
function ChooseDialog({
  data,
  onClose,
  onSaved,
}: {
  data: TenableConnectorSetting
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [search, setSearch] = useState('')
  const { term } = useSearchQuery(search)
  const orgs = useOrganizations({ status: 'active', perPage: 100, search: term })
  const current = data.organization?.id ?? null
  const [value, setValue] = useState(current ?? data.previous?.id ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const unchanged = value === '' || value === (current ?? NOBODY)

  const save = async () => {
    setBusy(true)
    setError(null)
    try {
      await saveTenableConnector({
        organization_id: value === NOBODY ? null : value,
        version: data.version,
      })
      toast.success(t('admin.tenableConnector.saved', 'Saved'))
      onSaved()
      onClose()
    } catch (e) {
      const conflict = t(
        'admin.settings.conflict',
        'Another administrator changed this setting. The latest values are shown.'
      )
      if (isSecondApprovalNeeded(e) || handleSaveConflict(e, onSaved, conflict)) {
        onClose()
        return
      }
      setError(
        e instanceof Error
          ? e.message
          : t('admin.settings.saveFailed', 'Could not save the setting')
      )
    } finally {
      setBusy(false)
    }
  }

  const choice = (optionValue: string, label: string, detail?: string) => (
    <Label
      key={optionValue}
      htmlFor={`${id}-${optionValue}`}
      className="flex cursor-pointer items-start gap-3 p-3 font-normal"
    >
      <RadioGroupItem id={`${id}-${optionValue}`} value={optionValue} />
      <span className="min-w-0">
        <span className="block font-medium break-words">{label}</span>
        {detail && <span className="text-muted-foreground text-cap block">{detail}</span>}
      </span>
    </Label>
  )

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {t('admin.tenableConnector.dialogTitle', "Who uses this platform's connector")}
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="space-y-3">
          {(search !== '' || (orgs.data?.total_pages ?? 1) > 1) && (
            <ListSearch
              value={search}
              onChange={setSearch}
              placeholder={t('admin.tenableConnector.search', 'Search organizations')}
            />
          )}
          {!orgs.data ? (
            <Skeleton className="h-32 w-full" />
          ) : (
            <RadioGroup
              value={value}
              onValueChange={setValue}
              className="bg-card max-h-64 gap-0 divide-y overflow-y-auto rounded-md border"
              aria-label={t('admin.tenableConnector.organization', 'Organization')}
            >
              {orgs.data.data.map((o) =>
                choice(
                  o.id,
                  o.name,
                  t(
                    'admin.tenableConnector.members',
                    '{count, plural, one {# member} other {# members}}',
                    { count: o.active_members }
                  )
                )
              )}
              {choice(NOBODY, t('admin.tenableConnector.nobody', 'No organization'))}
            </RadioGroup>
          )}
          <Alert>
            <AlertTriangle className="size-4" aria-hidden />
            <AlertDescription>
              {t(
                'admin.tenableConnector.trust',
                "Only choose an organization you trust. Their integration managers can reach other machines on the platform's network."
              )}
            </AlertDescription>
          </Alert>
        </DialogBody>
        <DialogSubmitError message={error} />
        <DialogFooter>
          <Button variant="outline" onClick={onClose} disabled={busy}>
            {t('admin.tenableConnector.cancel', 'Cancel')}
          </Button>
          <Button onClick={() => void save()} disabled={unchanged || busy || !orgs.data}>
            {busy && <Loader2 className="me-1.5 size-4 animate-spin" aria-hidden />}
            {t('admin.tenableConnector.save', 'Save')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
