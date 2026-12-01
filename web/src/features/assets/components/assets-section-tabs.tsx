'use client'

import { useMemo } from 'react'
import { usePathname } from 'next/navigation'
import { useTranslation } from '@/context/i18n-provider'
import { GatedSectionTabs } from '@/features/shared'
import { ASSET_ATTENTION_REASONS, ASSETS_SECTION_TABS } from '@/config/section-tabs'
import { useVisibleSectionTabs } from '@/lib/permissions'
import { useAttentionSummary } from './attention/use-attention-count'

/** The tab label's i18n key, by route (the config holds the English fallback). */
const TAB_LABEL_KEYS: Record<string, string> = {
  '/assets': 'assets.tabs.inventory',
  '/assets/attention': 'assets.tabs.attention',
  '/assets/groups': 'assets.tabs.groups',
  '/assets/changes': 'assets.tabs.changes',
}

const ATTENTION_HREF = '/assets/attention'
/**
 * The pages that send the counts' requests anyway: the inventory (its tab
 * strip is where the figure is read first) and Needs attention (its reasons
 * list). Other Assets pages show it from the cache only.
 */
const FETCHES_COUNT = (path: string) =>
  path === '/assets' ||
  path.startsWith(ATTENTION_HREF) ||
  path === '/assets/suggestions' ||
  path === '/assets/duplicates'

/**
 * Inventory, Needs attention, Groups, Activity: the route tabs of
 * Discovery > Assets (research/242 D1), directly under the page's
 * `PageHeader` (see docs/ui-style-contract.md).
 *
 * Needs attention shows how many reasons have work (the reasons listed on
 * that page, not a sum of assets: one asset can miss an owner and a scan at
 * once). The page itself says it in words over its list ("3 reasons need
 * work"); here the unit is read by assistive technology and shown on hover.
 * The counts are one read (GET /assets/attention/summary), which counts each
 * reason with its own list's filter for the reader's data scope, and is shared
 * with the page, never repeated; pages that do not send it for themselves add
 * no request (cache only). Zero shows nothing.
 */
export function AssetsSectionTabs() {
  const { t } = useTranslation()
  const visible = useVisibleSectionTabs(ASSETS_SECTION_TABS)
  const showsAttention = visible.some((tab) => tab.href === ATTENTION_HREF)
  const cacheOnly = !FETCHES_COUNT(usePathname() ?? '')
  const reasons = useVisibleSectionTabs(ASSET_ATTENTION_REASONS)
  const reasonIds = useMemo(() => new Set(reasons.map((r) => r.id as string)), [reasons])
  const { withWork: waiting } = useAttentionSummary(reasonIds, showsAttention, { cacheOnly })
  const tabs = useMemo(
    () =>
      ASSETS_SECTION_TABS.map((tab) => {
        const key = TAB_LABEL_KEYS[tab.href]
        return key ? { ...tab, label: t(key, tab.label) } : tab
      }),
    [t]
  )
  return (
    <GatedSectionTabs
      tabs={tabs}
      label={t('assets.tabs.aria', 'Assets sections')}
      counts={{ [ATTENTION_HREF]: waiting }}
      countUnits={{
        [ATTENTION_HREF]: t(
          'assets.tabs.attentionReasonsUnit',
          '{count, plural, one {reason needs work} other {reasons need work}}',
          { count: waiting ?? 0 }
        ),
      }}
    />
  )
}
