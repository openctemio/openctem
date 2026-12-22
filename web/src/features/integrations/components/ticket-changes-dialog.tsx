'use client'

/**
 * What OpenCTEM writes to the tickets of one connection
 * (server/docs/specs/ticket-sync-switches.md). Each switch saves at once.
 */

import { useState } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsRow, SettingsSwitchRow } from '@/features/shared/components/settings-fields'
import { getErrorMessage } from '@/lib/api/error-handler'

import { setTicketSync, useTicketSync, type TicketSyncChange } from '../api/use-ticket-sync'
import type { Integration } from '../types/integration.types'

export function TicketChangesDialog({
  integration,
  open,
  onOpenChange,
}: {
  integration: Integration
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation()
  const { data, isLoading } = useTicketSync(integration.id, open)
  const [saving, setSaving] = useState(false)

  async function save(change: TicketSyncChange) {
    setSaving(true)
    try {
      await setTicketSync(integration.id, change)
    } catch (err) {
      toast.error(getErrorMessage(err, t('ticketingIntegration.changes.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('ticketingIntegration.outbound.title')}</DialogTitle>
          <DialogDescription>
            {t('ticketingIntegration.outbound.description', undefined, { name: integration.name })}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : !data ? (
            <p className="text-sm text-muted-foreground">
              {t('ticketingIntegration.changes.unknown')}
            </p>
          ) : (
            <div>
              <SettingsSwitchRow
                label={t('ticketingIntegration.outbound.followLabel')}
                hint={t('ticketingIntegration.outbound.followHint')}
                checked={data.ticket_follows_finding}
                disabled={saving}
                onCheckedChange={(on) => void save({ ticket_follows_finding: on })}
              />
              {data.ticket_follows_finding && !data.ticket_follows_unmapped && (
                <SettingsRow label={t('ticketingIntegration.outbound.unmappedStill')}>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={saving}
                    onClick={() => void save({ ticket_follows_unmapped: true })}
                  >
                    {t('ticketingIntegration.outbound.sameButton')}
                  </Button>
                </SettingsRow>
              )}
              <SettingsSwitchRow
                label={t('ticketingIntegration.outbound.commentsLabel')}
                hint={t('ticketingIntegration.outbound.commentsHint')}
                checked={data.check_result_comments}
                disabled={saving}
                onCheckedChange={(on) => void save({ check_result_comments: on })}
              />
            </div>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}

/**
 * On a field mapping: its statuses move no ticket while the connection's
 * switch is off. Silent while that is not known.
 */
export function TicketsDoNotFollowNote({ integrationId }: { integrationId: string }) {
  const { t } = useTranslation()
  const { data } = useTicketSync(integrationId)
  if (!data || data.ticket_follows_finding) return null
  return (
    <p role="status" className="text-sm text-muted-foreground">
      {t('ticketingIntegration.outbound.mappingOff')}
    </p>
  )
}
