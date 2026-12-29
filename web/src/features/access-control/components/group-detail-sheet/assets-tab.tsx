import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Box,
  Plus,
  Trash2,
  Globe,
  Database,
  Server,
  Cloud,
  Layers,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react'
import { DataTableRowActions, EmptyState } from '@/features/shared'
import { type GroupAsset } from '@/features/access-control'
import { useState, useEffect } from 'react'
import { ListSearch } from '@/features/shared/components/list-search'

interface AssetsTabProps {
  assets: GroupAsset[]
  totalCount: number
  isLoading: boolean
  limit: number
  offset: number
  onPageChange: (offset: number) => void
  /** The team sees every asset (full data access): the list below adds nothing to that. */
  seesAll?: boolean
  /** The three callbacks are omitted when the caller may not change the
   *  team's assets; their controls are then hidden. */
  onAddAsset?: () => void
  onBulkAddAssets?: () => void
  onRemoveAsset?: (id: string, name: string) => void
}

export function AssetsTab({
  assets,
  totalCount,
  isLoading,
  limit,
  offset,
  onPageChange,
  seesAll = false,
  onAddAsset,
  onBulkAddAssets,
  onRemoveAsset,
}: AssetsTabProps) {
  const { t } = useTranslation()
  const [searchQuery, setSearchQuery] = useState('')

  // Reset to first page when search query changes
  useEffect(() => {
    if (searchQuery) {
      onPageChange(0)
    }
  }, [searchQuery, onPageChange])

  const filteredAssets = searchQuery
    ? assets.filter(
        (item) =>
          item.asset?.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
          item.asset?.type.toLowerCase().includes(searchQuery.toLowerCase())
      )
    : assets

  const currentPage = Math.floor(offset / limit) + 1
  const totalPages = Math.ceil(totalCount / limit)

  const getAssetIcon = (type: string) => {
    switch (type.toLowerCase()) {
      case 'domain':
        return <Globe className="h-4 w-4 text-muted-foreground" />
      case 'repository':
        return <Database className="h-4 w-4 text-muted-foreground" />
      case 'host':
        return <Server className="h-4 w-4 text-muted-foreground" />
      case 'cloud':
        return <Cloud className="h-4 w-4 text-muted-foreground" />
      default:
        return <Box className="h-4 w-4 text-muted-foreground" />
    }
  }

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-sm font-medium">
          {t('org.teamAssets.assignedTitle', 'Assigned assets ({count})', { count: totalCount })}
        </h4>
        <div className="flex items-center gap-2">
          {onBulkAddAssets && (
            <Button size="sm" variant="outline" onClick={onBulkAddAssets}>
              <Layers className="h-4 w-4" />
              {t('org.teamAssets.bulkAdd', 'Bulk add')}
            </Button>
          )}
          {onAddAsset && (
            <Button size="sm" onClick={onAddAsset}>
              <Plus className="h-4 w-4" />
              {t('org.teamAssets.assign', 'Assign asset')}
            </Button>
          )}
        </div>
      </div>

      {seesAll && (
        <p className="mb-4 text-body text-muted-foreground" data-testid="team-sees-all">
          {t(
            'org.teamAssets.seesAll',
            'Members of this team see every asset. Assets assigned here are the ones the team is responsible for.'
          )}
        </p>
      )}

      <ListSearch
        className="mb-4"
        value={searchQuery}
        onChange={setSearchQuery}
        placeholder={t('org.teamAssets.search', 'Search assets…')}
      />

      {isLoading ? (
        <div className="space-y-3">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-14 w-full" />
          ))}
        </div>
      ) : totalCount === 0 ? (
        <EmptyState
          icon={Box}
          title={t('org.teamAssets.emptyTitle', 'No assets assigned to this group')}
          card={false}
        />
      ) : filteredAssets.length === 0 ? (
        <div className="text-center py-8 text-muted-foreground">
          <p>
            {t('org.teamAssets.noMatch', 'No assets found matching "{query}"', {
              query: searchQuery,
            })}
          </p>
        </div>
      ) : (
        <div className="space-y-2">
          {filteredAssets.map((item) => (
            <div
              key={item.id}
              className="flex items-center justify-between p-3 rounded-lg border hover:bg-muted/50 transition-colors"
            >
              <div className="flex min-w-0 items-center gap-3">
                <div className="shrink-0 rounded-lg bg-muted p-2">
                  {getAssetIcon(item.asset?.type || 'unknown')}
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <p className="text-sm font-medium break-words">
                      {item.asset?.name || t('org.teamAssets.unknownAsset', 'Unknown asset')}
                    </p>
                    <Badge variant="outline" className="text-xs capitalize">
                      {t('org.teamAssets.ownerBadge', '{type} owner', {
                        type: t(`assets.ownershipType.${item.ownership_type}`, item.ownership_type),
                      })}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <span className="capitalize">
                      {item.asset?.type || t('org.teamAssets.unknownType', 'Unknown type')}
                    </span>
                    <span className="capitalize">
                      {item.asset?.status || t('org.teamAssets.unknownStatus', 'Unknown status')}
                    </span>
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                {onRemoveAsset && (
                  <DataTableRowActions
                    title={item.asset?.name || undefined}
                    actions={[
                      {
                        label: t('org.teamAssets.remove', 'Remove'),
                        icon: Trash2,
                        destructive: true,
                        onClick: () => onRemoveAsset(item.asset_id, item.asset?.name || 'Asset'),
                      },
                    ]}
                  />
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between mt-4 pt-4 border-t">
          <span className="text-xs text-muted-foreground">
            {t('org.teamAssets.pagination', 'Page {page} of {pages} ({total} total)', {
              page: currentPage,
              pages: totalPages,
              total: totalCount,
            })}
          </span>
          <div className="flex items-center gap-1">
            <IconButton
              label={t('common.table.previousPage', 'Previous page')}
              size="icon-sm"
              variant="outline"
              disabled={offset === 0}
              onClick={() => onPageChange(Math.max(0, offset - limit))}
            >
              <ChevronLeft className="h-4 w-4" />
            </IconButton>
            <IconButton
              label={t('common.table.nextPage', 'Next page')}
              size="icon-sm"
              variant="outline"
              disabled={offset + limit >= totalCount}
              onClick={() => onPageChange(offset + limit)}
            >
              <ChevronRight className="h-4 w-4" />
            </IconButton>
          </div>
        </div>
      )}
    </div>
  )
}
