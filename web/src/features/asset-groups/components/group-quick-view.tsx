'use client'

import { ClampedText, DESCRIPTION_LINES } from '@/features/shared/components/clamped-text'
import { useRouter } from 'next/navigation'
import { useState } from 'react'
import {
  ExternalLink,
  Hash,
  Link as LinkIcon,
  Package,
  Pencil,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react'
import { toast } from 'sonner'

import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { useTranslation } from '@/context/i18n-provider'
import { Skeleton } from '@/components/ui/skeleton'
import { TooltipProvider } from '@/components/ui/tooltip'
import {
  DetailCopyId,
  DetailField,
  DetailFieldGrid,
  DetailHeader,
  DetailSection,
  DetailSections,
  DetailSheet,
  DetailSheetPageFooter,
  DetailStat,
  DetailStatGrid,
  RiskScoreBadge,
  type DetailMenuItem,
} from '@/features/shared'
import { copyToClipboard } from '@/lib/clipboard'
import { CRITICALITY_BADGE_SOFT, type CriticalityLevel } from '@/lib/criticality-colors'
import { CRITICALITY_LABEL_KEYS } from '@/lib/criticality'
import { Can, Permission, useHasPermission } from '@/lib/permissions'
import { cn } from '@/lib/utils'
import { useGroupAssets, useRemoveAssetsFromGroup } from '../hooks'
import type { AssetGroup } from '../types'
import { shareableLink } from '@/lib/org-link'
import { formatDate } from '@/lib/app-locale'
import { BreakText } from '@/features/shared/components/break-text'

// ============================================
// ASSETS IN THE GROUP
// ============================================

function QuickViewAssets({
  groupId,
  groupName,
  onRefresh,
}: {
  groupId: string
  groupName: string
  onRefresh?: () => void
}) {
  const { data: assets, isLoading, mutate: refreshAssets } = useGroupAssets(groupId)
  const { trigger: removeAssets, isMutating: isRemoving } = useRemoveAssetsFromGroup(groupId)
  const router = useRouter()
  const [removingId, setRemovingId] = useState<string | null>(null)
  const [pendingRemove, setPendingRemove] = useState<{ id: string; name: string } | null>(null)
  const { t } = useTranslation()

  const handleRemoveAsset = async (assetId: string) => {
    setRemovingId(assetId)
    try {
      await removeAssets([assetId])
      setPendingRemove(null)
      refreshAssets()
      onRefresh?.()
    } catch {
      // Error handled by hook
    } finally {
      setRemovingId(null)
    }
  }

  const displayAssets = (assets || []).slice(0, 5)

  return (
    <DetailSection
      title={t('assetGroups.quickView.recentAssets', 'Recent assets')}
      icon={Package}
      count={isLoading ? undefined : (assets?.length ?? 0)}
      actions={
        <Button
          variant="ghost"
          size="sm"
          className="h-7 text-xs"
          onClick={() => router.push(`/assets/groups/${groupId}?tab=assets`)}
        >
          {t('assetGroups.quickView.manageAll', 'Manage all')}
          <ExternalLink className="ms-1 h-3 w-3" />
        </Button>
      }
    >
      {isLoading ? (
        <div className="space-y-2">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      ) : displayAssets.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          {t('assetGroups.detail.emptyAssets', 'No assets in this group')}
        </p>
      ) : (
        <ul className="divide-y rounded-lg border">
          {displayAssets.map(
            (asset: { id: string; name: string; type: string; status?: string }) => {
              const status = asset.status || 'active'
              return (
                <li
                  key={asset.id}
                  className="group flex items-center justify-between gap-2 px-3 py-2 hover:bg-muted/50"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium break-words">
                      <BreakText>{asset.name}</BreakText>
                    </p>
                    <p className="text-xs text-muted-foreground">{asset.type}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        status === 'active' && 'border-success/30 bg-success/10 text-success'
                      )}
                    >
                      {status}
                    </Badge>
                    <Can permission={Permission.AssetGroupsWrite}>
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={t(
                          'assetGroups.quickView.removeAsset',
                          'Remove {name} from the group',
                          {
                            name: asset.name,
                          }
                        )}
                        className="text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100 hover:text-destructive focus-visible:opacity-100"
                        onClick={(e) => {
                          e.stopPropagation()
                          setPendingRemove({ id: asset.id, name: asset.name })
                        }}
                        disabled={isRemoving}
                      >
                        {removingId === asset.id ? (
                          <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <X className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    </Can>
                  </div>
                </li>
              )
            }
          )}
        </ul>
      )}
      <ConfirmDialog
        open={pendingRemove !== null}
        onOpenChange={(open) => !open && setPendingRemove(null)}
        destructive
        title={t('confirm.assetGroup.removeAssetTitle', 'Remove {name} from {group}?', {
          name: pendingRemove?.name ?? '',
          group: groupName,
        })}
        desc={t(
          'confirm.assetGroup.removeAssetDesc',
          'The asset leaves the group, so scans and rules that target the group no longer cover it. The asset itself is not deleted.'
        )}
        confirmText={t('confirm.remove', 'Remove')}
        isLoading={removingId !== null}
        handleConfirm={() => (pendingRemove ? handleRemoveAsset(pendingRemove.id) : undefined)}
      />
    </DetailSection>
  )
}

// ============================================
// QUICK VIEW SHEET
// ============================================

interface GroupQuickViewProps {
  group: AssetGroup | null
  onClose: () => void
  onEdit: (group: AssetGroup) => void
  onDelete: (group: AssetGroup) => void
  onRefresh: () => void
}

export function GroupQuickView({
  group,
  onClose,
  onEdit,
  onDelete,
  onRefresh,
}: GroupQuickViewProps) {
  const router = useRouter()
  const canWrite = useHasPermission(Permission.AssetGroupsWrite)
  const canDelete = useHasPermission(Permission.AssetGroupsDelete)
  const { t } = useTranslation()
  if (!group) return null

  const menu: DetailMenuItem[] = [
    {
      label: t('assetGroups.action.copyId', 'Copy ID'),
      icon: Hash,
      onSelect: () => {
        copyToClipboard(group.id)
        toast.success(t('assetGroups.idCopied', 'Group ID copied'))
      },
    },
    {
      label: t('assetGroups.action.copyLink', 'Copy link'),
      icon: LinkIcon,
      onSelect: () => {
        copyToClipboard(shareableLink(`/assets/groups/${group.id}`))
        toast.success(t('assetGroups.linkCopied', 'Link copied'))
      },
    },
  ]
  if (canDelete) {
    menu.push({
      label: t('assetGroups.detail.deleteGroup', 'Delete group'),
      icon: Trash2,
      destructive: true,
      separatorBefore: true,
      onSelect: () => {
        onClose()
        onDelete(group)
      },
    })
  }

  const criticality = group.criticality as CriticalityLevel

  return (
    <TooltipProvider>
      <DetailSheet
        open
        onOpenChange={(open) => !open && onClose()}
        header={
          <DetailHeader
            title={group.name}
            badges={
              <>
                <Badge variant="secondary">
                  {t(`assetGroups.environment.${group.environment}`, group.environment)}
                </Badge>
                <Badge variant="outline" className={CRITICALITY_BADGE_SOFT[criticality]}>
                  {t(CRITICALITY_LABEL_KEYS[criticality] ?? '', group.criticality)}
                </Badge>
              </>
            }
            meta={[
              t('assetGroups.quickView.kind', 'Asset group'),
              group.owner
                ? t('assetGroups.quickView.ownerName', 'owner {name}', { name: group.owner })
                : t('assetGroups.quickView.noOwner', 'no owner'),
            ]}
            actions={
              <>
                {canWrite && (
                  <Button
                    size="sm"
                    onClick={() => {
                      onClose()
                      onEdit(group)
                    }}
                  >
                    <Pencil className="h-4 w-4" />
                    {t('assetGroups.action.edit', 'Edit')}
                  </Button>
                )}
              </>
            }
            menu={menu}
            onClose={onClose}
          />
        }
      >
        <div className="space-y-5">
          <DetailStatGrid aria-label={t('assetGroups.quickView.keyNumbers', 'Key numbers')}>
            <DetailStat label={t('assetGroups.col.assets', 'Assets')} value={group.assetCount} />
            <DetailStat
              label={t('assetGroups.col.findings', 'Findings')}
              value={group.findingCount}
              tone={group.findingCount > 0 ? 'warning' : 'default'}
            />
            <DetailStat
              label={t('assetGroups.quickView.risk', 'Risk')}
              value={<RiskScoreBadge score={group.riskScore} />}
            />
          </DetailStatGrid>

          <DetailSections>
            {group.description && (
              <DetailSection title={t('assetGroups.basic.description', 'Description')}>
                <ClampedText
                  as="p"
                  lines={DESCRIPTION_LINES}
                  keepLines
                  className="text-sm leading-relaxed text-muted-foreground"
                >
                  {group.description}
                </ClampedText>
              </DetailSection>
            )}

            <QuickViewAssets groupId={group.id} groupName={group.name} onRefresh={onRefresh} />

            <DetailSection title={t('assetGroups.quickView.details', 'Details')}>
              <DetailFieldGrid>
                <DetailField label={t('assetGroups.detail.owner', 'Owner')}>
                  {group.owner || t('assetGroups.detail.unassigned', 'Unassigned')}
                </DetailField>
                <DetailField label={t('assetGroups.detail.info.created', 'Created')}>
                  {formatDate(new Date(group.createdAt))}
                </DetailField>
                <DetailField label={t('assetGroups.detail.stat.lastUpdated', 'Last updated')}>
                  {formatDate(new Date(group.updatedAt))}
                </DetailField>
                <DetailField label={t('assetGroups.quickView.id', 'ID')} full>
                  <DetailCopyId id={group.id} label={t('assetGroups.detail.info.id', 'Group ID')} />
                </DetailField>
              </DetailFieldGrid>
            </DetailSection>
          </DetailSections>
        </div>
        <DetailSheetPageFooter
          onOpen={() => {
            onClose()
            router.push(`/assets/groups/${group.id}`)
          }}
          label={t('assetGroups.action.openFullPage', 'Open full page')}
        />
      </DetailSheet>
    </TooltipProvider>
  )
}
