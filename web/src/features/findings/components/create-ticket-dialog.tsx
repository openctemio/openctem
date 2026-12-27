'use client'

import { useState } from 'react'
import { ExternalLink } from 'lucide-react'

import Link from '@/components/link'
import { SafeExternalLink } from '@/components/safe-external-link'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { DialogSubmitError } from '@/components/ui/dialog-submit-error'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { campaignHref } from '@/features/pentest/lib/campaign-links'
import { EmptyState } from '@/features/shared/components/empty-state'
import { KeyValueList } from '@/features/shared/components/text-layout'
import { ApiClientError, getErrorMessage } from '@/lib/api/error-handler'
import { safeText } from '@/lib/api/error-message'
import { mutate } from '@/lib/swr-mutate'

import { useCreateFindingTicketApi } from '../api/use-findings-api'
import {
  useTicketOptions,
  type TicketDestination,
  type TicketOptions,
  type TicketProject,
} from '../api/use-ticket-options'

interface CreateTicketDialogProps {
  findingId: string
  findingTitle?: string
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** Refusals with their own sentence; any other one gets the general one. */
const REFUSALS = new Set([
  'pentest_campaign_route_only',
  'pentest_without_campaign',
  'tlp_red',
  'tlp_above_tracker_limit',
  'destination_removed',
])

const projectId = (p: Pick<TicketDestination, 'integration_id' | 'project_key'>) =>
  `${p.integration_id}/${p.project_key}`

function siteName(site: string): string {
  try {
    return new URL(site).host
  } catch {
    return site
  }
}

/** A project's destination with one of its types. */
function destinationOf(p: TicketProject, type = p.types[0]): TicketDestination {
  return {
    integration_id: p.integration_id,
    project_key: p.project_key,
    ...(type.id ? { issue_type_id: type.id } : {}),
    issue_type: type.name,
  }
}

/**
 * No clear answer: the tracker may have created the ticket. A 502 carries the
 * tracker's answer in a plain sentence, which is shown instead.
 */
function mayExist(err: unknown): boolean {
  if (!(err instanceof ApiClientError)) return true
  return err.statusCode === 0 || (err.statusCode >= 500 && err.statusCode !== 502)
}

function TicketLink({ ticketKey, url }: { ticketKey: string; url: string }) {
  return (
    <SafeExternalLink
      href={url}
      className="inline-flex items-center gap-1 font-medium text-foreground underline"
    >
      {ticketKey}
      <ExternalLink className="h-3.5 w-3.5" aria-hidden />
    </SafeExternalLink>
  )
}

function WhatIsSent({ sends }: { sends: NonNullable<TicketOptions['sends']> }) {
  const { t } = useTranslation()
  return (
    <section className="space-y-2 rounded-lg border p-3">
      <h3 className="text-sm font-medium">
        {t('findings.createTicket.receives', undefined, {
          level: t(`findings.createTicket.level.${sends.level}`),
        })}
      </h3>
      <KeyValueList
        items={sends.fields.map((f) => ({
          key: f.name,
          label: f.name,
          value: (
            <span className="line-clamp-3">{f.value || t('findings.createTicket.valueSet')}</span>
          ),
        }))}
      />
      {!!sends.left_out?.length && (
        <p className="text-sm text-muted-foreground">
          {t('findings.createTicket.leftOut', undefined, { fields: sends.left_out.join(', ') })}
        </p>
      )}
    </section>
  )
}

/**
 * Create a Jira ticket from a finding. The dialog opens with the destination
 * the organization's rules choose and shows what is sent; it creates exactly
 * the destination on the screen.
 */
export function CreateTicketDialog({
  findingId,
  findingTitle,
  open,
  onOpenChange,
}: CreateTicketDialogProps) {
  const { t } = useTranslation()
  const [pick, setPick] = useState<TicketDestination>()
  const [another, setAnother] = useState(false)
  const [missing, setMissing] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const [created, setCreated] = useState<{ key: string; url: string } | null>(null)

  const { data, error, isLoading, mutate: reload } = useTicketOptions(findingId, open, pick)
  const { trigger, isMutating } = useCreateFindingTicketApi(findingId)

  function change(next: boolean) {
    if (!next) {
      setPick(undefined)
      setAnother(false)
      setMissing(false)
      setFailure(null)
      setCreated(null)
    }
    onOpenChange(next)
  }

  function choose(next: TicketDestination) {
    setPick(next)
    setMissing(false)
    setFailure(null)
  }

  const chosen = pick ?? data?.chosen
  const project = data?.projects.find((p) => chosen && projectId(p) === projectId(chosen))
  // What is on the screen for the last answer is not shown for a new choice.
  const answered =
    !!chosen &&
    !!data?.chosen &&
    projectId(chosen) === projectId(data.chosen) &&
    chosen.issue_type === data.chosen.issue_type
  const canCreate =
    !!data &&
    !data.refusal &&
    data.projects.length > 0 &&
    !created &&
    (another || !data.tickets.length)

  async function handleCreate() {
    if (!chosen) {
      setMissing(true)
      document.getElementById('ticket-project')?.focus()
      return
    }
    setFailure(null)
    try {
      const info = await trigger({ ...chosen, confirm_below_threshold: true })
      setCreated({ key: info.ticket_key, url: info.ticket_url })
      // The finding shows its new ticket.
      await mutate((key) => typeof key === 'string' && key.includes(`/findings/${findingId}`))
    } catch (err) {
      const failed = t('findings.createTicket.failed')
      if (mayExist(err)) setFailure(t('findings.createTicket.mayExist'))
      else if (err instanceof ApiClientError && err.statusCode === 502)
        // The server's own sentence about what the tracker answered.
        setFailure(safeText(err.message, failed))
      else setFailure(getErrorMessage(err, failed))
    }
  }

  let body
  if (created) {
    body = (
      <p className="text-sm" role="status">
        {t('findings.createTicket.createdText')}{' '}
        <TicketLink ticketKey={created.key} url={created.url} />
      </p>
    )
  } else if (isLoading && !data) {
    body = <Skeleton className="h-40 w-full" />
  } else if (error && !data) {
    body = <p className="text-sm">{t('findings.createTicket.loadFailed')}</p>
  } else if (data?.refusal) {
    body = (
      <div className="space-y-2 text-sm">
        <p>
          {t(
            `findings.createTicket.refusal.${REFUSALS.has(data.refusal) ? data.refusal : 'other'}`
          )}
        </p>
        {data.campaign_id && (
          <Link href={campaignHref(data.campaign_id)} className="font-medium underline">
            {t('findings.createTicket.openCampaign')}
          </Link>
        )}
      </div>
    )
  } else if (data && !data.projects.length) {
    body = (
      <EmptyState
        card={false}
        title={t('findings.createTicket.noTrackerTitle')}
        description={t('findings.createTicket.noTracker')}
      />
    )
  } else if (data?.tickets.length && !another) {
    body = (
      <div className="space-y-2 text-sm">
        <p>{t('findings.createTicket.exists')}</p>
        <ul className="space-y-1">
          {data.tickets.map((x) => (
            <li key={x.url}>
              <TicketLink ticketKey={x.key} url={x.url} />
            </li>
          ))}
        </ul>
      </div>
    )
  } else if (data) {
    body = (
      <div className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="ticket-project">{t('findings.createTicket.project')}</Label>
          <Select
            value={chosen ? projectId(chosen) : ''}
            onValueChange={(v) => {
              const next = data.projects.find((p) => projectId(p) === v)
              if (next) choose(destinationOf(next))
            }}
          >
            <SelectTrigger
              id="ticket-project"
              className="w-full"
              aria-invalid={missing || undefined}
              aria-describedby={missing ? 'ticket-project-missing' : undefined}
            >
              <SelectValue placeholder={t('findings.createTicket.pickProject')} />
            </SelectTrigger>
            <SelectContent>
              {data.projects.map((p) => (
                <SelectItem key={projectId(p)} value={projectId(p)}>
                  {p.project_key}, {siteName(p.site)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          {missing && (
            <p id="ticket-project-missing" className="text-sm text-destructive">
              {t('findings.createTicket.projectMissing')}
            </p>
          )}
        </div>
        {project && chosen && (
          <div className="space-y-2">
            <Label htmlFor="ticket-issue-type">{t('findings.createTicket.issueType')}</Label>
            <Select
              value={chosen.issue_type}
              onValueChange={(v) => {
                const type = project.types.find((x) => x.name === v)
                if (type) choose(destinationOf(project, type))
              }}
            >
              <SelectTrigger id="ticket-issue-type" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {project.types.map((x) => (
                  <SelectItem key={x.id ?? x.name} value={x.name}>
                    {x.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}
        {answered && data.sends ? (
          <WhatIsSent sends={data.sends} />
        ) : (
          chosen &&
          (error ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3">
              <p className="text-sm">{t('findings.createTicket.previewFailed')}</p>
              <Button type="button" variant="outline" size="sm" onClick={() => void reload()}>
                {t('findings.createTicket.retryButton')}
              </Button>
            </div>
          ) : (
            <Skeleton className="h-28 w-full" />
          ))
        )}
        {answered && data.below_policy && (
          <p className="text-sm text-muted-foreground">{t('findings.createTicket.belowPolicy')}</p>
        )}
      </div>
    )
  }

  return (
    <Dialog open={open} onOpenChange={change}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>{t('findings.createTicket.title')}</DialogTitle>
          <DialogDescription>
            {findingTitle ?? t('findings.createTicket.description')}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>{body}</DialogBody>
        <DialogSubmitError message={failure} />
        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => change(false)}>
            {canCreate ? t('common.cancel') : t('common.close')}
          </Button>
          {!created &&
            !data?.refusal &&
            !!data?.projects.length &&
            !!data.tickets.length &&
            !another && (
              <Button type="button" variant="outline" onClick={() => setAnother(true)}>
                {t('findings.createTicket.anotherButton')}
              </Button>
            )}
          {canCreate && (
            <Button
              type="button"
              onClick={handleCreate}
              disabled={isMutating || (!!chosen && !answered)}
            >
              {isMutating ? t('findings.createTicket.creating') : t('findings.createTicket.submit')}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
