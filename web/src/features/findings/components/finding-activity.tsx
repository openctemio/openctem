'use client'

/**
 * A finding's activity trigger + panel. The finding page, the findings-list
 * drawer and the pentest finding sheet all render this, so the three cannot
 * drift apart.
 */

import { forwardRef, useMemo } from 'react'
import { useCanMutate } from '@/lib/permissions'
import { useTranslation } from '@/context/i18n-provider'
import {
  EntityActivity,
  type EntityActivityHandle,
} from '@/features/activity/components/entity-activity'
import type { UseActivityPanelOptions } from '@/features/activity/hooks/use-activity-panel'
import {
  useFindingActivityFeed,
  type FindingActivityFeed,
} from '../hooks/use-finding-activity-feed'
import type { ActivityItem } from '@/features/activity/types'
import type { Activity } from '../types'

export interface FindingActivityProps {
  findingId: string
  /** The finding's title, under the panel title. */
  subject?: string
  /** Synthetic entries from the finding record ("Recorded by …"). */
  fromFinding?: Activity[]
  /** Fetch nothing while false (a closed drawer). */
  enabled?: boolean
  /** `?activity=open` on a page; `false` in a drawer. */
  urlParam?: UseActivityPanelOptions['urlParam']
  legacyTab?: UseActivityPanelOptions['legacyTab']
  /** `C` opens the composer. One per page. */
  shortcut?: boolean
  /**
   * Extra reason the viewer may not comment (a locked pentest campaign); the
   * `findings:write` permission is always required.
   */
  readOnly?: boolean
  /**
   * A pentest finding: every campaign member comments through the pentest
   * route; `clientVisibility` is what the viewer may do with the client
   * ("choose": lead, reviewer, admin; "client": the client, whose comments
   * the client side reads; "team": everyone else, team-only).
   */
  pentest?: { clientVisibility: 'choose' | 'client' | 'team' }
  onTriageActivity?: () => void
  className?: string
}

export const FindingActivity = forwardRef<EntityActivityHandle, FindingActivityProps>(
  function FindingActivity({ enabled = true, fromFinding, onTriageActivity, ...props }, ref) {
    const feed = useFindingActivityFeed(props.findingId, {
      enabled,
      fromFinding,
      onTriageActivity,
      pentest: !!props.pentest,
      // The live channel carries team-only comments: a campaign client
      // reads the filtered feed only (the API refuses the subscription).
      live: props.pentest?.clientVisibility !== 'client',
    })
    return <FindingActivityView ref={ref} feed={feed} {...props} />
  }
)

/** Only the newest answer is on the page, so only its entry is a link. */
export function linkNewestAIAnswer(items: ActivityItem[], onOpen: () => void): ActivityItem[] {
  let newest: ActivityItem | undefined
  for (const i of items) {
    if (i.kind === 'event' && i.aiAnswer && (!newest || i.at > newest.at)) newest = i
  }
  return newest ? items.map((i) => (i === newest ? { ...i, onOpen } : i)) : items
}

export interface FindingActivityViewProps extends Omit<
  FindingActivityProps,
  'enabled' | 'fromFinding' | 'onTriageActivity'
> {
  /** The page already runs `useFindingActivityFeed` (it also needs the raw activities). */
  feed: FindingActivityFeed
  /** The page shows the AI's answer: the newest "finished AI triage" leads there. */
  onOpenAIAnswer?: () => void
}

export const FindingActivityView = forwardRef<EntityActivityHandle, FindingActivityViewProps>(
  function FindingActivityView(
    {
      feed,
      findingId,
      subject,
      urlParam,
      legacyTab,
      shortcut,
      readOnly,
      pentest,
      className,
      onOpenAIAnswer,
    },
    ref
  ) {
    const { t } = useTranslation()
    // POST /findings/{id}/comments needs findings:comment; without it the
    // composer is not offered (instead of a 403 on Send). Edits, deletes and
    // reactions use the same permission.
    const canManageFinding = useCanMutate('POST /api/v1/findings/{id}/comments') && !readOnly
    // A pentest finding takes comments, edits of one's own comments and
    // reactions from every campaign member, clients included (the pentest
    // routes need pentest:findings:read; the API checks the campaign role).
    const canPentestComment =
      useCanMutate('POST /api/v1/pentest/findings/{id}/comments') && !readOnly
    const canComment = pentest ? canPentestComment : canManageFinding

    const items = useMemo(
      () => (onOpenAIAnswer ? linkNewestAIAnswer(feed.items, onOpenAIAnswer) : feed.items),
      [feed.items, onOpenAIAnswer]
    )

    return (
      <EntityActivity
        ref={ref}
        entityKey={`finding:${findingId}`}
        subject={subject}
        items={items}
        total={feed.total}
        loading={feed.loading}
        error={feed.error}
        onRetry={() => void feed.retry()}
        hasOlder={feed.hasOlder}
        loadingOlder={feed.loadingOlder}
        onLoadOlder={feed.loadOlder}
        live={feed.live}
        onPanelOpen={feed.onPanelOpen}
        composer={
          canComment
            ? {
                onSend: feed.sendComment,
                allowInternal: !pentest || pentest.clientVisibility !== 'client',
                visibility: pentest?.clientVisibility,
              }
            : undefined
        }
        onEditComment={canComment ? feed.editComment : undefined}
        onDeleteComment={canComment ? feed.deleteComment : undefined}
        onToggleReaction={canComment ? feed.toggleReaction : undefined}
        urlParam={urlParam}
        legacyTab={legacyTab}
        shortcut={shortcut}
        triggerClassName={className}
        emptyDescription={
          canComment
            ? t('findings.activity.startDiscussion', 'Start the discussion below.')
            : undefined
        }
      />
    )
  }
)
