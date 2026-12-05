'use client'

import * as React from 'react'
import { Layers } from 'lucide-react'

import Link from '@/components/link'

import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState, ErrorState, ListItem, MetaItem, RelativeTime } from '@/features/shared'
import { cn } from '@/lib/utils'

import { useAssetTechnologies, type AssetTechnology } from '../../hooks/use-asset-technologies'
import { technologyFindingsHref } from '../service-cells/open-findings-link'
import { groupByCategory, useCategoryLabel } from './technologies-by-category'
import { technologySourceLabel } from './technology-source'

/**
 * The asset's Technologies tab (RFC-112): every technology probes detected,
 * and every software a finding was matched on, grouped by category, with
 * version, the tool's confidence, the source and first and last seen. A
 * technology whose software has open findings links to them ("3 open
 * findings"), so this tab and the Findings tab name the same software. A
 * technology the latest scan no longer reported says so instead of
 * vanishing (docs: asset-technologies.md, "Software and findings"). A row per
 * technology: the name on its own line, one metadata line under it
 * (research/244), so the name is never squeezed.
 */
export function AssetTechnologiesTab({
  assetId,
  className,
}: {
  assetId: string
  className?: string
}) {
  const { t } = useTranslation()
  const label = useCategoryLabel()
  const { data, error, isLoading, mutate } = useAssetTechnologies(assetId)

  if (isLoading) {
    return (
      <div className={cn('space-y-2', className)} aria-busy="true">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    )
  }
  if (error) {
    return (
      <div className={className}>
        <ErrorState
          title={t('assets.technologies.listName', 'the technology list')}
          error={error}
          onRetry={() => void mutate()}
        />
      </div>
    )
  }
  const items = data ?? []
  if (items.length === 0) {
    return (
      <EmptyState
        icon={Layers}
        title={t('assets.technologies.emptyTitle', 'No technologies detected')}
        description={t(
          'assets.technologies.emptyHint',
          'Technologies appear when a web probe fingerprints the asset: its web server, frameworks, JavaScript libraries, CDN, hosting, WAF, analytics tags and security headers.'
        )}
        className={className}
      />
    )
  }
  return (
    <div className={cn('space-y-4', className)}>
      {groupByCategory(items).map((g) => (
        <section key={g.category} aria-label={label(g.category)} className="space-y-1.5">
          <h4 className="text-xs font-medium text-muted-foreground">
            {label(g.category)} <span className="tabular-nums">({g.items.length})</span>
          </h4>
          <ul className="divide-y rounded-lg border">
            {g.items.map((item) => (
              <ListItem
                key={item.name}
                title={
                  <>
                    {item.name}
                    {item.version && (
                      <span className="ms-1.5 font-normal tabular-nums text-muted-foreground">
                        {item.version}
                      </span>
                    )}
                  </>
                }
                meta={[
                  <TechnologyFindings key="findings" assetId={assetId} item={item} />,
                  item.still_reported === false ? (
                    <span key="reported">
                      {t('assets.technologies.notInLatestScan', 'Not in the latest scan')}
                    </span>
                  ) : null,
                  item.confidence
                    ? t('assets.technologies.confidence', 'Confidence {value}', {
                        value: item.confidence,
                      })
                    : null,
                  item.source
                    ? t('assets.technologies.source', 'Source: {source}', {
                        source: technologySourceLabel(item.source, t),
                      })
                    : null,
                  <MetaItem key="first" label={t('assets.technologies.firstSeen', 'First seen')}>
                    <RelativeTime date={item.first_seen_at} past />
                  </MetaItem>,
                  <MetaItem key="last" label={t('assets.technologies.lastSeen', 'Last seen')}>
                    <RelativeTime date={item.last_seen_at} past />
                  </MetaItem>,
                ]}
              />
            ))}
          </ul>
        </section>
      ))}
    </div>
  )
}

/**
 * The open findings matched on one technology's software, as a link to them,
 * and the versions they were matched on when the technology now shows
 * another one. Nothing when the software has no open findings or the caller
 * cannot read findings.
 */
function TechnologyFindings({ assetId, item }: { assetId: string; item: AssetTechnology }) {
  const { t } = useTranslation()
  const count = item.open_findings ?? 0
  const ids = item.finding_component_ids ?? []
  if (count <= 0 || ids.length === 0) return null
  const versions = (item.finding_versions ?? []).filter((v) => v && v !== item.version)
  return (
    <span>
      <Link
        href={technologyFindingsHref(assetId, ids)}
        className="font-medium text-foreground underline-offset-2 hover:underline"
      >
        {t(
          'assets.technologies.openFindings',
          '{count, plural, one {# open finding} other {# open findings}}',
          { count }
        )}
      </Link>
      {versions.length > 0 && (
        <span className="ms-1">
          {t('assets.technologies.findingsVersion', '(matched on version {versions})', {
            versions: versions.join(', '),
          })}
        </span>
      )}
    </span>
  )
}
