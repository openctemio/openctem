'use client'

import { HealthStatus } from '@/components/ui/health-status'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import { integrationStatusGroup, type IntegrationStatusGroup } from './integration-list'
import { IntegrationHealth } from './integration-health'

/** What a notification channel says about itself: its connection and its sends. */
export interface ChannelDelivery {
  status?: string
  undelivered?: { count: number; error?: string; last_at?: string }
  delivery_unknown?: boolean
}

/** A channel that did not get messages needs attention, whatever its last connection test said. */
export function channelStatusGroup(channel: ChannelDelivery): IntegrationStatusGroup | null {
  const group = integrationStatusGroup(channel.status)
  return group === 'connected' && channel.undelivered ? 'attention' : group
}

/** The state of a channel; "Connected" only when nothing is known to have failed since. */
export function ChannelHealth({ channel }: { channel: ChannelDelivery }) {
  const { t } = useTranslation()
  if (channel.status !== 'connected' || !channel.undelivered)
    return <IntegrationHealth status={channel.status} />
  return (
    <HealthStatus
      state="warn"
      value="undelivered"
      label={t('notificationChannels.delivery.notDelivered', 'Messages not delivered')}
    />
  )
}

/** How many messages the channel did not get, when, and the last reason. */
export function UndeliveredNote({
  channel,
  className,
}: {
  channel: ChannelDelivery
  className?: string
}) {
  const { t } = useTranslation()
  if (channel.delivery_unknown)
    return (
      <span className={cn('block text-xs text-muted-foreground', className)}>
        {t('notificationChannels.delivery.unknown', 'Whether messages arrived could not be read.')}
      </span>
    )
  const u = channel.undelivered
  if (!u) return null
  const reason = u.error ? toDisplayText(u.error, 300) : ''
  return (
    <span
      data-testid="undelivered-note"
      title={reason || undefined}
      className={cn('line-clamp-2 block text-xs [overflow-wrap:anywhere] text-warning', className)}
    >
      {t(
        'notificationChannels.delivery.count',
        '{count, plural, one {# message} other {# messages}} not delivered',
        { count: u.count }
      )}
      {u.last_at && (
        <>
          {', '}
          <RelativeTime date={u.last_at} past />
        </>
      )}
      {reason && `. ${reason}`}
    </span>
  )
}
