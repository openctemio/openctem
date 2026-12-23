'use client'

/**
 * Whether one ticketing connection works, line by line, each line with at most
 * one fix (server/docs/specs/ticketing-connection-page.md).
 */

import { useCallback, useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'

import { useBreadcrumbTitle } from '@/components/layout'
import Link from '@/components/link'
import { SafeExternalLink } from '@/components/safe-external-link'
import { Button } from '@/components/ui/button'
import { HealthStatus } from '@/components/ui/health-status'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsPage } from '@/features/shared/components/settings-page'
import { SettingsRow } from '@/features/shared/components/settings-fields'
import { SettingsSection } from '@/features/shared/components/settings-section'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useCanMutate } from '@/lib/permissions/can-mutate'

import { setFindingFollowsTicket } from '../api/use-ticket-sync'
import {
  useTicketingStatus,
  type ConnectionProject,
  type StatusLine,
} from '../api/use-ticketing-status'
import { useIntegrationApi, useTestIntegrationApi } from '../api/use-integrations-api'
import { startAutomaticCheck } from '../lib/automatic-check'
import {
  issueTypeName,
  lineFix,
  lineSign,
  lineText,
  refusedMapping,
  type LineFix,
} from '../lib/connection-lines'
import { CONNECTION_STATE_HEALTH } from '../lib/connection-state'
import type { Integration } from '../types/integration.types'
import { TurnOnChangesDialog } from './jira-changes-line'
import { JiraWebhookDialog } from './jira-webhook-dialog'
import { TicketChangesDialog } from './ticket-changes-dialog'
import {
  ConfigureTicketingDialog,
  TicketingRowActions,
  UpdateJiraTokenDialog,
} from './ticketing-row-actions'

const P = 'ticketingIntegration.connection'
const FIX_LABEL: Record<LineFix, string> = {
  token: 'ticketingIntegration.token.action',
  project: `${P}.fix.project`,
  to_jira: `${P}.fix.change`,
  from_jira: 'ticketingIntegration.changes.onButton',
  webhook: `${P}.fix.webhook`,
}

const mappingHref = (id: string) =>
  `/settings/integrations/ticketing/mappings/${encodeURIComponent(id)}`

function OpenMapping({ id }: { id: string }) {
  const { t } = useTranslation()
  return (
    <Button variant="outline" size="sm" asChild>
      <Link href={mappingHref(id)}>{t(`${P}.fix.mapping`)}</Link>
    </Button>
  )
}

export function TicketingConnectionPage({ id }: { id: string }) {
  const { t, locale } = useTranslation()
  const connection = useIntegrationApi(id)
  const status = useTicketingStatus(id)
  const { trigger: test } = useTestIntegrationApi(id)
  const mayTest = useCanMutate('POST /api/v1/integrations/{id}/test')
  const mayEdit = useCanMutate(
    'PUT /api/v1/integrations/{id}',
    'PUT /api/v1/integrations/{id}/ticket-sync',
    'POST /api/v1/integrations/{id}/jira-webhook/secret/rotate'
  )
  const [checking, setChecking] = useState(false)
  const [fix, setFix] = useState<LineFix | null>(null)

  // The last connection read stays while a dialog's save reads it again, so
  // that dialog does not close under the person.
  const [integration, setIntegration] = useState<Integration | undefined>(connection.data)
  if (connection.data && connection.data !== integration) setIntegration(connection.data)
  useBreadcrumbTitle(integration?.name)

  const { mutate: readStatus, data } = status
  const { mutate: readConnection } = connection
  const refresh = useCallback(
    () => Promise.all([readStatus(), readConnection()]),
    [readStatus, readConnection]
  )

  const running = useRef(false)
  const check = useCallback(async () => {
    if (running.current) return
    running.current = true
    setChecking(true)
    try {
      await test()
      await refresh()
    } catch (err) {
      toast.error(getErrorMessage(err, t(`${P}.checkFailed`)))
    } finally {
      running.current = false
      setChecking(false)
    }
  }, [test, refresh, t])

  // An old proof is checked once by itself, whatever comes out of it. The state
  // is read first: somebody else may have checked since it was last shown.
  const login = data?.lines.find((l) => l.id === 'login')
  const due = !!data?.check_due && (login?.code === 'old' || login?.code === 'never')
  const reading = status.isValidating
  useEffect(() => {
    if (due && mayTest && !reading && startAutomaticCheck(id)) void check()
  }, [due, mayTest, reading, id, check])

  const error = status.error ?? connection.error
  if (!data || !integration) {
    return (
      <SettingsPage
        title={integration?.name ?? t(`${P}.title`)}
        state={error ? 'error' : 'loading'}
        error={error}
        onRetry={() => void refresh()}
      />
    )
  }

  const closeFix = (open: boolean) => {
    if (open) return
    setFix(null)
    void refresh()
  }
  const dialog = { integration, open: true, onOpenChange: closeFix }
  const projects = data.projects ?? []

  return (
    <SettingsPage
      title={integration.name}
      description={
        integration.base_url ? (
          <SafeExternalLink href={integration.base_url}>
            {integration.base_url.replace(/^https?:\/\//, '')}
          </SafeExternalLink>
        ) : undefined
      }
      readOnly={mayEdit ? undefined : t(`${P}.viewOnly`)}
      actions={
        <>
          <HealthStatus
            state={CONNECTION_STATE_HEALTH[data.state]}
            value={data.state}
            label={t(`ticketingIntegration.state.${data.state}`)}
          />
          {mayTest && data.state !== 'disconnected' && (
            <Button size="sm" disabled={checking} onClick={() => void check()}>
              {t(`${P}.${checking ? 'checking' : 'checkNow'}`)}
            </Button>
          )}
          <TicketingRowActions integration={integration} />
        </>
      }
    >
      <SettingsSection framed id="connection-works" title={t(`${P}.works`)}>
        <ul aria-labelledby="connection-works" aria-busy={checking}>
          {data.lines.map((line) => (
            <ConnectionLine
              key={line.id}
              line={line}
              locale={locale}
              mapping={refusedMapping(line, projects)}
              onFix={mayEdit ? setFix : undefined}
            />
          ))}
        </ul>
      </SettingsSection>

      <SettingsSection framed id="connection-receives" title={t(`${P}.receives`)}>
        {projects.length === 0 ? (
          <p className="text-dense text-muted-foreground">{t(`${P}.receivesNone`)}</p>
        ) : (
          <ul aria-labelledby="connection-receives">
            {projects.map((p) => (
              <ProjectRow key={p.mapping_id ?? p.project_key} project={p} />
            ))}
          </ul>
        )}
      </SettingsSection>

      {/* Mounted when opened, so that each starts from what is stored now. */}
      {fix === 'token' && <UpdateJiraTokenDialog {...dialog} />}
      {fix === 'project' && <ConfigureTicketingDialog {...dialog} />}
      {fix === 'to_jira' && <TicketChangesDialog {...dialog} />}
      {fix === 'webhook' && <JiraWebhookDialog {...dialog} />}
      <TurnOnChangesDialog
        open={fix === 'from_jira'}
        onOpenChange={(open) => !open && setFix(null)}
        onConfirm={async () => {
          try {
            await setFindingFollowsTicket(id, true)
          } catch (err) {
            toast.error(getErrorMessage(err, t('ticketingIntegration.changes.saveFailed')))
          }
          await refresh()
        }}
      />
    </SettingsPage>
  )
}

function ConnectionLine({
  line,
  locale,
  mapping,
  onFix,
}: {
  line: StatusLine
  locale?: string
  mapping: string | null
  /** Missing for a person who may only read. */
  onFix?: (fix: LineFix) => void
}) {
  const { t } = useTranslation()
  const name = t(`${P}.line.${line.id}`)
  const sign = lineSign(line)
  const fix = lineFix(line, t)
  const button =
    fix && onFix ? (
      <Button variant="outline" size="sm" onClick={() => onFix(fix)}>
        {t(FIX_LABEL[fix])}
      </Button>
    ) : mapping ? (
      <OpenMapping id={mapping} />
    ) : undefined
  return (
    <li aria-label={name}>
      <SettingsRow
        label={
          <span className="flex min-w-0 items-center gap-2">
            <HealthStatus iconOnly state={sign.state} label={t(sign.key)} />
            {name}
          </span>
        }
        hint={
          <>
            {lineText(line, t, locale).map((sentence) => (
              <span key={sentence} className="block break-words">
                {sentence}
              </span>
            ))}
            {line.ticket_key && line.ticket_url && (
              <SafeExternalLink href={line.ticket_url}>{line.ticket_key}</SafeExternalLink>
            )}
          </>
        }
      >
        {button}
      </SettingsRow>
    </li>
  )
}

function ProjectRow({ project: p }: { project: ConnectionProject }) {
  const { t } = useTranslation()
  const kind = t(`ticketMapping.kind.${p.kind === 'task' ? 'task' : 'finding'}Short`)
  const mapping = !p.mapping_id
    ? t(`${P}.noMapping`)
    : p.version === 0
      ? t('ticketMapping.connection.oneNotPublished', undefined, { kind })
      : t('ticketMapping.connection.one', undefined, { kind, v: p.version })
  return (
    <li aria-label={p.project_key}>
      <SettingsRow
        label={p.project_key}
        hint={
          <>
            <span className="block">{t(`findings.createTicket.level.${p.level}`)}</span>
            <span className="block">{mapping}</span>
            {p.mapping_id && !issueTypeName(p.issue_type) && (
              <span className="block">{t(`${P}.text.typeUnknown`)}</span>
            )}
            {p.log_only && <span className="block">{t('ticketMapping.list.dryRunHint')}</span>}
          </>
        }
      >
        {p.mapping_id && <OpenMapping id={p.mapping_id} />}
      </SettingsRow>
    </li>
  )
}
