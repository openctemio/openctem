'use client'

/**
 * Changes from Jira, one row for each connection: a switch and one sentence
 * that says how they arrive and when Jira last answered, or what is wrong and
 * what to do. Not a table column: there the sentence is cut, and a phone card
 * leaves it out.
 */

import { useState } from 'react'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { getErrorMessage } from '@/lib/api/error-handler'
import { SettingsRow, SettingsSwitchRow } from '@/features/shared/components/settings-fields'
import { SettingsSection } from '@/features/shared/components/settings-section'
import { formatRelativePast } from '@/lib/format-date'
import { cn } from '@/lib/utils'

import {
  setFindingFollowsTicket,
  useTicketSync,
  type ChangesFromJira,
} from '../api/use-ticket-sync'
import type { Integration } from '../types/integration.types'

type T = ReturnType<typeof useTranslation>['t']

/** The one sentence about a connection's changes. */
export function jiraChangesText(c: ChangesFromJira, t: T, locale?: string): string {
  switch (c.state) {
    case 'off':
      return c.last_ignored_message_at
        ? t('ticketingIntegration.changes.offIgnored')
        : t('ticketingIntegration.changes.off')
    case 'paused':
      return t('ticketingIntegration.changes.paused')
    case 'waiting':
      return t('ticketingIntegration.changes.waiting')
    case 'starting':
      return t('ticketingIntegration.changes.starting')
    case 'on': {
      const time = formatRelativePast(c.last_read_at, locale) ?? ''
      return c.via === 'webhook'
        ? t('ticketingIntegration.changes.webhook', undefined, { time })
        : t('ticketingIntegration.changes.reading', undefined, {
            minutes: Math.round((c.read_every_seconds ?? 120) / 60),
            time,
          })
    }
    case 'problem':
      return t(`ticketingIntegration.changes.problem.${c.problem ?? 'late'}`, undefined, {
        project: c.problem_project ?? '',
      })
  }
}

/** The question before ticket moves may change findings. */
export function TurnOnChangesDialog({
  open,
  onOpenChange,
  onConfirm,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  onConfirm: () => Promise<void>
}) {
  const { t } = useTranslation()
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={onOpenChange}
      title={t('ticketingIntegration.changes.onTitle')}
      desc={t('ticketingIntegration.changes.onDesc')}
      consequences={[
        t('ticketingIntegration.changes.onKeepsOpen'),
        t('ticketingIntegration.changes.onNoOldChanges'),
      ]}
      confirmText={t('ticketingIntegration.changes.onButton')}
      handleConfirm={async () => {
        onOpenChange(false)
        await onConfirm()
      }}
    />
  )
}

function JiraChangesRow({ integration }: { integration: Integration }) {
  const { t, locale } = useTranslation()
  const { data, error, isLoading } = useTicketSync(integration.id)
  const [askOn, setAskOn] = useState(false)
  const [saving, setSaving] = useState(false)

  if (isLoading) {
    return <SettingsRow label={integration.name} hint={<Skeleton className="h-4 w-48" />} />
  }
  if (error || !data) {
    return <SettingsRow label={integration.name} hint={t('ticketingIntegration.changes.unknown')} />
  }

  async function save(on: boolean) {
    setSaving(true)
    try {
      await setFindingFollowsTicket(integration.id, on)
    } catch (err) {
      toast.error(getErrorMessage(err, t('ticketingIntegration.changes.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  const changes = data.changes_from_jira
  const attention =
    changes.state === 'problem' || (changes.state === 'off' && !!changes.last_ignored_message_at)
  return (
    <>
      <SettingsSwitchRow
        label={integration.name}
        hint={
          <span role="status" className={cn(attention && 'text-warning')}>
            {jiraChangesText(changes, t, locale)}
          </span>
        }
        checked={data.finding_follows_ticket}
        disabled={saving}
        onCheckedChange={(on) => (on ? setAskOn(true) : void save(false))}
      />
      <TurnOnChangesDialog open={askOn} onOpenChange={setAskOn} onConfirm={() => save(true)} />
    </>
  )
}

/** One row for each Jira connection; nothing without one. */
export function JiraChangesSection({ integrations }: { integrations: Integration[] }) {
  const { t } = useTranslation()
  const jira = integrations.filter((i) => i.provider === 'jira')
  if (jira.length === 0) return null
  return (
    <SettingsSection framed id="jira-changes" title={t('ticketingIntegration.changes.title')}>
      {jira.map((i) => (
        <JiraChangesRow key={i.id} integration={i} />
      ))}
    </SettingsSection>
  )
}
