'use client'

import { useTranslation } from '@/context/i18n-provider'
import { ChevronDown, ExternalLink, RefreshCw } from 'lucide-react'
import { cn } from '@/lib/utils'
import { Badge } from '@/components/ui/badge'
import { HealthStatus } from '@/components/ui/health-status'
import { SeverityBadge } from '@/components/ui/severity-badge'
import type { HealthState } from '@/lib/health-colors'
import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import {
  useNotificationEventsApi,
  invalidateNotificationEventsCache,
} from '@/features/integrations/api/use-integrations-api'
import type {
  NotificationEventEntry,
  NotificationEventStatus,
} from '@/features/integrations/types/integration.types'
import { SafeExternalLink } from '@/components/safe-external-link'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { EmptyState } from '@/features/shared/components/empty-state'

interface NotificationEventsProps {
  integrationId: string
  limit?: number
}

const STATUS_HEALTH: Record<NotificationEventStatus, { state: HealthState; labelKey: string }> = {
  completed: { state: 'ok', labelKey: 'sent' },
  failed: { state: 'down', labelKey: 'failed' },
  skipped: { state: 'off', labelKey: 'skipped' },
}

function NotificationEventItem({ entry }: { entry: NotificationEventEntry }) {
  const { t } = useTranslation()
  // Get the first send result for this integration (already filtered by backend)
  const sendResult = entry.send_results?.[0]

  // Use the send result status if available (success/failed), otherwise fall back to event status
  const integrationStatus =
    sendResult?.status === 'success'
      ? 'completed'
      : sendResult?.status === 'failed'
        ? 'failed'
        : entry.status

  const statusConfig =
    STATUS_HEALTH[integrationStatus as NotificationEventStatus] || STATUS_HEALTH.completed

  return (
    <div className="flex items-start gap-3 py-3 border-b last:border-b-0">
      {/* Content */}
      <div className="flex-1 min-w-0 space-y-1">
        {/* Title, Severity and Status */}
        <div className="flex items-start gap-2">
          <span className="font-medium text-sm truncate flex-1">{entry.title}</span>
          <SeverityBadge severity={entry.severity} className="flex-shrink-0" />
          <HealthStatus
            state={statusConfig.state}
            value={integrationStatus}
            label={
              statusConfig.labelKey === 'sent'
                ? t('notifications.events.sent', 'Sent')
                : statusConfig.labelKey === 'failed'
                  ? t('notifications.events.failed', 'Failed')
                  : t('notifications.events.skipped', 'Skipped')
            }
          />
        </div>

        {/* Body preview */}
        {entry.body && <p className="text-xs text-muted-foreground line-clamp-2">{entry.body}</p>}

        {/* Error message if failed */}
        {sendResult?.status === 'failed' && sendResult?.error && (
          <div className="rounded border border-destructive/30 px-2 py-1 text-xs text-destructive">
            <span className="font-semibold">Error:</span> {sendResult.error}
          </div>
        )}

        {/* Footer: time and URL */}
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <RelativeTime date={entry.processed_at} />
          {entry.url && (
            <>
              <span>|</span>
              <SafeExternalLink
                href={entry.url}
                className="flex items-center gap-1 hover:underline text-primary"
              >
                {t('notifications.events.viewLink', 'View link')}
                <ExternalLink className="h-3 w-3" />
              </SafeExternalLink>
            </>
          )}
          {sendResult?.message_id && (
            <>
              <span>|</span>
              <span className="font-mono text-xs opacity-60">
                ID: {sendResult.message_id.slice(0, 8)}...
              </span>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

export function NotificationEvents({ integrationId, limit = 10 }: NotificationEventsProps) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useNotificationEventsApi(integrationId, { limit })

  const handleRefresh = async () => {
    await invalidateNotificationEventsCache(integrationId)
    mutate()
  }

  const history = data?.data || []

  return (
    <Collapsible defaultOpen={false} className="space-y-2">
      <div className="flex items-center justify-between">
        <CollapsibleTrigger asChild>
          <Button variant="ghost" size="sm" className="gap-2 p-0 h-auto font-medium">
            <ChevronDown className="h-4 w-4 transition-transform duration-200 [&[data-state=open]>svg]:rotate-180" />
            {t('notifications.events.recent', 'Recent notifications')}
            {history.length > 0 && (
              <Badge variant="secondary" className="ms-1">
                {history.length}
              </Badge>
            )}
          </Button>
        </CollapsibleTrigger>
        <IconButton
          label={t('common.refresh', 'Refresh')}
          variant="ghost"

          onClick={(e) => {
            e.stopPropagation()
            handleRefresh()
          }}
          disabled={isLoading}
        >
          <RefreshCw className={cn('h-3 w-3', isLoading && 'animate-spin')} />
        </IconButton>
      </div>

      <CollapsibleContent className="space-y-2">
        <div className="border rounded-md">
          {isLoading ? (
            <div className="p-4 text-center text-sm text-muted-foreground">Loading...</div>
          ) : error ? (
            <div className="p-4 text-center text-sm text-destructive">
              {t('notifications.events.loadError', 'Failed to load notifications')}
            </div>
          ) : history.length === 0 ? (
            <EmptyState
              card={false}
              title={t('notifications.events.none', 'No notifications sent yet')}
            />
          ) : (
            <ScrollArea className="h-[200px]">
              <div className="p-2">
                {history.map((entry) => (
                  <NotificationEventItem key={entry.id} entry={entry} />
                ))}
              </div>
            </ScrollArea>
          )}
        </div>
      </CollapsibleContent>
    </Collapsible>
  )
}
