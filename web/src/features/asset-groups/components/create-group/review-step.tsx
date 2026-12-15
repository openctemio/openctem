/**
 * Review Step
 *
 * Final step to review all group settings before creation
 */

'use client'

import { HealthStatus } from '@/components/ui/health-status'
import * as React from 'react'
import { FolderOpen, Server, Plus, AlertCircle, Building2, User, Tags } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Separator } from '@/components/ui/separator'
import { cn } from '@/lib/utils'
import { CRITICALITY_DOT_COLORS } from '@/lib/criticality-colors'
import {
  CRITICALITY_LABEL_KEYS,
  CRITICALITY_LABELS,
  RATED_CRITICALITY_LEVELS,
  type RatedCriticality,
} from '@/lib/criticality'
import type { Asset, AssetType } from '@/features/assets/types'
import { ASSET_TYPE_LABELS, ASSET_TYPE_TILE } from '@/features/assets/types'
import type { CreateGroupFormData } from './types'
import { useTranslation } from '@/context/i18n-provider'
import { draftToDocument, isDraftEmpty, parseDomains } from '../../lib/group-rule'
import { countPasteLines } from '../../lib/group-paste'
import { formatNumber } from '@/lib/app-locale'

interface ReviewStepProps {
  data: CreateGroupFormData
  ungroupedAssets: Asset[]
}

const ENVIRONMENT_KEYS = {
  production: 'assetGroups.environment.production',
  staging: 'assetGroups.environment.staging',
  development: 'assetGroups.environment.development',
  testing: 'assetGroups.environment.testing',
}

const CRITICALITY_CONFIG = Object.fromEntries(
  RATED_CRITICALITY_LEVELS.map((c) => [
    c,
    { label: CRITICALITY_LABELS[c], color: CRITICALITY_DOT_COLORS[c] },
  ])
) as Record<RatedCriticality, { label: string; color: string }>

export function ReviewStep({ data, ungroupedAssets }: ReviewStepProps) {
  const { t } = useTranslation()
  const ruleOn = !isDraftEmpty(data.rule)
  const ruleDoc = ruleOn ? draftToDocument(data.rule) : null
  const pasteLines = countPasteLines(data.pasteText)
  // Get selected assets details
  const selectedAssets = React.useMemo(
    () => ungroupedAssets.filter((a) => data.selectedAssetIds.includes(a.id)),
    [ungroupedAssets, data.selectedAssetIds]
  )

  // Calculate totals
  const totalAssets = selectedAssets.length + data.newAssets.length

  // Group assets by type for summary
  const assetsByType = React.useMemo(() => {
    const counts: Partial<Record<AssetType, { existing: number; new: number }>> = {}

    selectedAssets.forEach((asset) => {
      if (!counts[asset.type]) {
        counts[asset.type] = { existing: 0, new: 0 }
      }
      counts[asset.type]!.existing++
    })

    data.newAssets.forEach((asset) => {
      if (!counts[asset.type]) {
        counts[asset.type] = { existing: 0, new: 0 }
      }
      counts[asset.type]!.new++
    })

    return Object.entries(counts).filter(
      ([, value]) => value && (value.existing > 0 || value.new > 0)
    )
  }, [selectedAssets, data.newAssets])

  // Validation warnings
  const warnings: string[] = []
  if (!data.name.trim()) {
    warnings.push(t('assetGroups.create.nameRequired', 'Group name is required'))
  }
  data.newAssets.forEach((asset, index) => {
    if (!asset.name.trim()) {
      warnings.push(
        t('assetGroups.review.assetMissingName', 'New asset {n} is missing a name', {
          n: index + 1,
        })
      )
    }
  })

  const critConfig = CRITICALITY_CONFIG[data.criticality]

  return (
    <div className="flex flex-col h-full p-6 space-y-4">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-medium">
            {t('assetGroups.review.title', 'Review and create')}
          </h3>
          <p className="text-xs text-muted-foreground">
            {t('assetGroups.review.subtitle', 'Review your group settings before creating')}
          </p>
        </div>
        {warnings.length === 0 ? (
          <HealthStatus state="ok" label={t('assetGroups.review.ready', 'Ready to create')} />
        ) : (
          <Badge variant="destructive">
            <AlertCircle className="h-3 w-3 me-1" />
            {t('assetGroups.review.issues', '{count, plural, one {# issue} other {# issues}}', {
              count: warnings.length,
            })}
          </Badge>
        )}
      </div>

      {/* Warnings */}
      {warnings.length > 0 && (
        <div className="rounded-lg border border-destructive/50 bg-destructive/10 p-3">
          <div className="flex items-center gap-2 text-destructive mb-2">
            <AlertCircle className="h-4 w-4" />
            <span className="text-sm font-medium">
              {t('assetGroups.review.fixIssues', 'Please fix these issues:')}
            </span>
          </div>
          <ul className="text-sm text-destructive/80 space-y-1 ms-6 list-disc">
            {warnings.map((warning, i) => (
              <li key={i}>{warning}</li>
            ))}
          </ul>
        </div>
      )}

      <ScrollArea className="flex-1 min-h-[280px] max-h-[350px]">
        <div className="space-y-6">
          {/* Group Info */}
          <div className="rounded-lg border p-4">
            <div className="flex items-center gap-3 mb-4">
              <div className="h-12 w-12 rounded-lg bg-primary/10 flex items-center justify-center">
                <FolderOpen className="h-6 w-6 text-primary" />
              </div>
              <div>
                <h4 className="font-semibold">
                  {data.name || t('assetGroups.review.unnamed', 'Unnamed group')}
                </h4>
                {data.description && (
                  <p className="text-sm text-muted-foreground">{data.description}</p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-4 mb-4">
              <div>
                <p className="text-xs text-muted-foreground mb-1">
                  {t('assetGroups.bulk.environment', 'Environment')}
                </p>
                <Badge variant="outline">{t(ENVIRONMENT_KEYS[data.environment])}</Badge>
              </div>
              <div>
                <p className="text-xs text-muted-foreground mb-1">
                  {t('assetGroups.bulk.criticality', 'Criticality')}
                </p>
                <Badge className={cn(critConfig.color, 'text-white')}>
                  {t(CRITICALITY_LABEL_KEYS[data.criticality], critConfig.label)}
                </Badge>
              </div>
            </div>

            {/* Business Context */}
            {(data.businessUnit || data.owner || data.tags.length > 0) && (
              <div className="border-t pt-3 mt-3 space-y-2">
                {data.businessUnit && (
                  <div className="flex items-center gap-2 text-sm">
                    <Building2 className="h-3.5 w-3.5 text-muted-foreground" />
                    <span className="text-muted-foreground">
                      {t('assetGroups.review.businessUnit', 'Business unit:')}
                    </span>
                    <span className="font-medium">{data.businessUnit}</span>
                  </div>
                )}
                {data.owner && (
                  <div className="flex items-center gap-2 text-sm">
                    <User className="h-3.5 w-3.5 text-muted-foreground" />
                    <span className="text-muted-foreground">
                      {t('assetGroups.review.owner', 'Owner:')}
                    </span>
                    <span className="font-medium">{data.owner}</span>
                    {data.ownerEmail && (
                      <span className="text-muted-foreground">({data.ownerEmail})</span>
                    )}
                  </div>
                )}
                {data.tags.length > 0 && (
                  <div className="flex items-center gap-2 text-sm flex-wrap">
                    <Tags className="h-3.5 w-3.5 text-muted-foreground" />
                    <span className="text-muted-foreground">
                      {t('assetGroups.review.tags', 'Tags:')}
                    </span>
                    {data.tags.map((tag) => (
                      <Badge key={tag} variant="secondary" className="text-xs">
                        {tag}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <Separator />

          {/* Members that fill themselves */}
          {(ruleOn || pasteLines > 0) && (
            <div className="space-y-2" data-testid="review-members">
              <h4 className="text-sm font-medium">
                {t('assetGroups.members.review.title', 'Automatic members')}
              </h4>
              {ruleDoc && (
                <p className="text-sm text-muted-foreground">
                  {t(
                    'assetGroups.members.review.rule',
                    'A rule keeps the group up to date: {conditions}',
                    {
                      conditions: [
                        parseDomains(data.rule.domainsText).join(', '),
                        ...(ruleDoc.filter.types ?? []),
                        ...(ruleDoc.filter.tags ?? []).map((tg) => `#${tg}`),
                        ruleDoc.filter.search ? `"${ruleDoc.filter.search}"` : '',
                      ]
                        .filter(Boolean)
                        .join(', '),
                    }
                  )}
                </p>
              )}
              {pasteLines > 0 && (
                <p className="text-sm text-muted-foreground">
                  {t(
                    'assetGroups.members.review.paste',
                    '{count} pasted lines are matched when the group is created',
                    {
                      count: formatNumber(pasteLines),
                    }
                  )}
                </p>
              )}
            </div>
          )}

          {/* Assets Summary. With members that fill themselves and nothing
              picked by hand there is no count to show: "0 total" would
              contradict the rule's own preview. */}
          <div className="space-y-3">
            {!(totalAssets === 0 && (ruleOn || pasteLines > 0)) && (
              <div className="flex items-center justify-between">
                <h4 className="text-sm font-medium">
                  {t('assetGroups.review.assetsSummary', 'Assets summary')}
                </h4>
                <Badge variant="secondary">
                  <Server className="h-3 w-3 me-1" />
                  {ruleOn || pasteLines > 0
                    ? t('assetGroups.review.pickedByHand', '{count} picked by hand', {
                        count: totalAssets,
                      })
                    : t('assetGroups.review.total', '{count} total', { count: totalAssets })}
                </Badge>
              </div>
            )}

            {totalAssets === 0 && (ruleOn || pasteLines > 0) ? null : totalAssets === 0 ? (
              <div className="rounded-lg border border-dashed p-4 text-center text-muted-foreground">
                <p className="text-sm">
                  {t('assetGroups.review.noAssets', 'No assets will be added to this group')}
                </p>
                <p className="text-xs">
                  {t('assetGroups.review.addLater', 'You can add assets later')}
                </p>
              </div>
            ) : (
              <div className="space-y-3">
                {/* Existing assets */}
                {selectedAssets.length > 0 && (
                  <div className="rounded-lg border p-3">
                    <div className="flex items-center justify-between mb-2">
                      <p className="text-sm font-medium">
                        {t('assetGroups.review.existingAssets', 'Existing assets')}
                      </p>
                      <Badge variant="outline">{selectedAssets.length}</Badge>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {selectedAssets.slice(0, 8).map((asset) => {
                        const colors = ASSET_TYPE_TILE
                        return (
                          <Badge
                            key={asset.id}
                            variant="secondary"
                            className={cn('gap-1', colors.bg)}
                          >
                            <span className={cn('text-xs', colors.text)}>
                              {asset.type.charAt(0).toUpperCase()}
                            </span>
                            {asset.name}
                          </Badge>
                        )
                      })}
                      {selectedAssets.length > 8 && (
                        <Badge variant="outline">
                          {t('assetGroups.review.more', '+{count} more', {
                            count: selectedAssets.length - 8,
                          })}
                        </Badge>
                      )}
                    </div>
                  </div>
                )}

                {/* New assets */}
                {data.newAssets.length > 0 && (
                  <div className="rounded-lg border p-3">
                    <div className="flex items-center justify-between mb-2">
                      <p className="text-sm font-medium flex items-center gap-1">
                        <Plus className="h-3 w-3" />
                        {t('assetGroups.review.newAssets', 'New assets')}
                      </p>
                      <Badge variant="outline">{data.newAssets.length}</Badge>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {data.newAssets.slice(0, 8).map((asset) => {
                        const colors = ASSET_TYPE_TILE
                        return (
                          <Badge
                            key={asset.id}
                            variant="secondary"
                            className={cn('gap-1', colors.bg)}
                          >
                            <span className={cn('text-xs', colors.text)}>
                              {asset.type.charAt(0).toUpperCase()}
                            </span>
                            {asset.name || t('assetGroups.review.unnamedAsset', 'Unnamed')}
                          </Badge>
                        )
                      })}
                      {data.newAssets.length > 8 && (
                        <Badge variant="outline">
                          {t('assetGroups.review.more', '+{count} more', {
                            count: data.newAssets.length - 8,
                          })}
                        </Badge>
                      )}
                    </div>
                  </div>
                )}

                {/* By type breakdown */}
                {assetsByType.length > 0 && (
                  <div className="rounded-lg bg-muted/50 p-3">
                    <p className="text-xs text-muted-foreground mb-2">
                      {t('assetGroups.review.breakdown', 'Breakdown by type:')}
                    </p>
                    <div className="grid grid-cols-2 gap-2">
                      {assetsByType.map(([type, counts]) => {
                        const colors = ASSET_TYPE_TILE
                        const total = counts.existing + counts.new
                        return (
                          <div key={type} className="flex items-center justify-between text-sm">
                            <div className="flex items-center gap-2">
                              <div
                                className={cn(
                                  'h-6 w-6 rounded flex items-center justify-center',
                                  colors.bg
                                )}
                              >
                                <span className={cn('text-xs font-semibold', colors.text)}>
                                  {type.charAt(0).toUpperCase()}
                                </span>
                              </div>
                              <span>{ASSET_TYPE_LABELS[type as AssetType]}</span>
                            </div>
                            <span className="text-muted-foreground">
                              {total}
                              {counts.new > 0 && (
                                <span className="text-xs ms-1 text-success">(+{counts.new})</span>
                              )}
                            </span>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </ScrollArea>
    </div>
  )
}
