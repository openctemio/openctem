'use client'

/**
 * Assets › Needs attention (research/249): the page's decision queue. The
 * reasons list at the start (by impact, fixed order; reasons at 0 fold into
 * one "All clear" line), the selected reason's rows beside it with that
 * reason's bulk actions, so a person works through every reason without
 * leaving the page. Each reason keeps its own address
 * (`/assets/attention/no-owner`, `/assets/suggestions`, ...), so a reason is
 * linked to, reloaded and reached with Back. Below 1440 px the list is the
 * page and a reason opens as a full view with Back.
 *
 * Counts come from one read, GET /assets/attention/summary, which counts each
 * reason with its own list's filter, so they are the reader's data scope; a
 * reason the reader may not open (module off, no permission) is not listed.
 */

import { useMemo } from 'react'
import Link from '@/components/link'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { NoAccessState, PageHeader, PageLead, PageStack } from '@/features/shared'
import { ListCount } from '@/features/shared/components/list-title-row'
import { DecisionQueue, type DecisionQueueReason } from '@/features/shared/components/queue'
import { useTranslation } from '@/context/i18n-provider'
import { ASSET_ATTENTION_REASONS, type AttentionReasonDef } from '@/config/section-tabs'
import { formatNumber } from '@/lib/app-locale'
import { Permission, usePermissions, useVisibleSectionTabs } from '@/lib/permissions'
import { AssetsSectionTabs } from '../assets-section-tabs'
import { DedupReviewQueue } from '../dedup-review-queue'
import { AttentionAssetsQueue } from './attention-assets-queue'
import type { AttentionReason } from './attention-filters'
import { RelationshipSuggestionsQueue } from './relationship-suggestions-queue'
import { useAttentionSummary } from './use-attention-count'

export const ATTENTION_HREF = '/assets/attention'

export function AttentionWorkspace({ reason }: { reason?: AttentionReasonDef['id'] }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canRead = can(Permission.AssetsRead)
  const visible = useVisibleSectionTabs(ASSET_ATTENTION_REASONS)
  const visibleIds = useMemo(() => new Set(visible.map((r) => r.id as string)), [visible])
  const { counts, withWork, noAssets, failed } = useAttentionSummary(visibleIds, canRead)

  const reasons = useMemo<DecisionQueueReason[]>(
    () =>
      visible.map((r) => {
        const info = counts[r.id]
        const count = info?.count
        return {
          id: r.id,
          label: t(r.labelKey, r.label),
          why: t(r.whyKey, r.why),
          count,
          capped: info?.capped,
          countLabel:
            count === undefined
              ? undefined
              : `${formatNumber(count)} ${t(r.unitKey, r.unit, { count })}`,
          icon: r.icon,
          href: r.href,
        }
      }),
    [visible, counts, t]
  )

  const title = t('assets.overview.title', 'Assets')
  const nothingYet = noAssets && withWork === 0
  if (!canRead) {
    return (
      <Main>
        <PageStack>
          <PageHeader title={title} />
          <NoAccessState title={title} permission={Permission.AssetsRead} />
        </PageStack>
      </Main>
    )
  }

  return (
    <Main>
      <PageStack>
        <PageHeader title={title} />
        <AssetsSectionTabs />
        {withWork === 0 && !nothingYet ? (
          <PageLead state={t('assets.attention.summaryNone', 'Nothing needs attention')} />
        ) : (
          <PageLead
            title={t('assets.attention.back', 'Needs attention')}
            // Nothing to check yet: the row stays, without a figure.
            count={
              nothingYet ? undefined : (
                <ListCount
                  failed={!!failed && 'said-below'}
                  total={withWork ?? 0}
                  loading={withWork === undefined}
                  label={t(
                    'assets.attention.summary',
                    '{count, plural, one {1 reason needs work} other {# reasons need work}}',
                    { count: withWork ?? 0 }
                  )}
                />
              )
            }
            help={t(
              'assets.lead.attentionHelp',
              'Each reason lists its assets, and the number counts the reasons that have work.'
            )}
          />
        )}
        <DecisionQueue
          data-testid="attention-queue"
          listLabel={t('assets.attention.reasons', 'Reasons')}
          reasons={reasons}
          selectedId={reason}
          backHref={ATTENTION_HREF}
          backLabel={t('assets.attention.back', 'Needs attention')}
          firstRun={
            nothingYet
              ? {
                  title: t('assets.attention.noAssets', 'No assets to check yet'),
                  hint: t(
                    'assets.attention.noAssetsHint',
                    'Once there are assets, the ones that need something from you are listed here.'
                  ),
                  action: can(Permission.AssetsWrite) ? (
                    <Button asChild variant="outline">
                      <Link href="/assets">{t('assets.addButton.addAsset', 'Add asset')}</Link>
                    </Button>
                  ) : undefined,
                }
              : undefined
          }
        >
          {(r) =>
            r.id === 'relationships' ? (
              <RelationshipSuggestionsQueue />
            ) : r.id === 'duplicates' ? (
              <DedupReviewQueue />
            ) : (
              <AttentionAssetsQueue key={r.id} reason={r.id as AttentionReason} />
            )
          }
        </DecisionQueue>
      </PageStack>
    </Main>
  )
}
