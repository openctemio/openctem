'use client'

/**
 * Picks the organization's notification channel a Slack, Teams or webhook
 * step sends through, by name. The step stores the channel's id
 * (`integration_id`) in its settings; nobody has to find or type that id.
 * The API checks that the channel belongs to the organization.
 */

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useNotificationIntegrationsApi } from '@/features/integrations/api/use-integrations-api'

/** Step kinds that send through one of the organization's channels. */
const CHANNEL_KINDS = new Set(['slack', 'teams', 'webhook'])

export function sendsThroughChannel(kind: string | undefined): boolean {
  return !!kind && CHANNEL_KINDS.has(kind)
}

export function NotificationChannelPicker({
  kind,
  value,
  disabled,
  onChange,
}: {
  kind: string
  value: string | undefined
  disabled?: boolean
  onChange: (integrationId: string) => void
}) {
  const { t } = useTranslation()
  const { data, isLoading } = useNotificationIntegrationsApi()
  const channels = (data?.data ?? []).filter((i) => i.provider === kind)
  const missing = !!value && !isLoading && !channels.some((c) => c.id === value)
  return (
    <div className="space-y-1.5">
      <Label htmlFor="automation-notification-channel">
        {t('automations.inspector.sendTo', 'Send to')}
      </Label>
      <Select value={missing ? '' : (value ?? '')} onValueChange={onChange} disabled={disabled}>
        <SelectTrigger id="automation-notification-channel">
          <SelectValue
            placeholder={
              isLoading
                ? t('automations.inspector.channelsLoading', 'Loading channels')
                : t('automations.inspector.chooseConfiguredChannel', 'Choose a channel')
            }
          />
        </SelectTrigger>
        <SelectContent>
          {channels.map((c) => (
            <SelectItem key={c.id} value={c.id}>
              {c.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {!isLoading && (channels.length === 0 || missing) && (
        <p className="text-xs text-muted-foreground" data-testid="channel-picker-hint">
          {missing
            ? t(
                'automations.inspector.channelGone',
                'The channel this step used is gone. Choose another one.'
              )
            : t(
                'automations.inspector.noChannel',
                'No channel of this kind is set up for your organization yet.'
              )}{' '}
          <Link href="/settings/integrations/notifications" className="text-primary underline">
            {t('automations.inspector.addChannel', 'Add channel')}
          </Link>
        </p>
      )}
    </div>
  )
}
