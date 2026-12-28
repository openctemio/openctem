import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'
import { Loader2, Plus, Search, Box } from 'lucide-react'
import { Input } from '@/components/ui/input'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Select, SelectContent, SelectTrigger, SelectValue } from '@/components/ui/select'
import { type AssetOwnershipType, type GroupAsset } from '@/features/access-control'
import { useAssets } from '@/features/assets/hooks/use-assets'
import { useState, useEffect } from 'react'
import { useSearchQuery } from '@/hooks/use-search-query'
import { OwnershipSelectItems } from './ownership-select-items'
import { useTranslation } from '@/context/i18n-provider'
import { getAssetTypeLabel } from '@/features/assets/lib/asset-type-icon'
import { cn } from '@/lib/utils'

interface AddAssetDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  isAssigning: boolean
  onAssign: (assetId: string, ownershipType: AssetOwnershipType) => Promise<void>
  existingAssets: GroupAsset[]
}

export function AddAssetDialog({
  open,
  onOpenChange,
  isAssigning,
  onAssign,
  existingAssets,
}: AddAssetDialogProps) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const debouncedSearch = useSearchQuery(search).term

  const [selectedAssetId, setSelectedAssetId] = useState('')
  const [ownershipType, setOwnershipType] = useState<AssetOwnershipType>('secondary')

  // Only fetch assets when dialog is open (avoid unnecessary API calls)
  const { assets, isLoading } = useAssets({
    search: debouncedSearch,
    pageSize: 20,
    statuses: ['active'],
    skip: !open,
  })

  // Reset state when dialog opens/closes
  useEffect(() => {
    if (!open) {
      setSearch('')
      setSelectedAssetId('')
      setOwnershipType('secondary')
    }
  }, [open])

  const handleAssign = async () => {
    if (!selectedAssetId) return
    await onAssign(selectedAssetId, ownershipType)
  }

  const isAssetAssigned = (assetId: string) => {
    return existingAssets.some((ga) => ga.asset_id === assetId)
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>{t('org.assignAsset.title', 'Assign asset')}</DialogTitle>
          <DialogDescription>
            {t(
              'org.assignAsset.description',
              'Assign an asset to this team to grant access or ownership.'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-4 py-4">
            {/* Asset Selection */}
            <div className="space-y-2">
              <Label htmlFor="assign-asset-search">
                {t('org.assignAsset.select', 'Select asset')}
              </Label>
              <div className="relative">
                <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  role="searchbox"
                  id="assign-asset-search"
                  placeholder={t('org.assignAsset.search', 'Search for assets...')}
                  className="ps-9 mb-2"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>

              <div
                role="listbox"
                aria-label={t('org.assignAsset.select', 'Select asset')}
                aria-busy={isLoading}
                className="border rounded-md max-h-[200px] overflow-y-auto p-1 space-y-1"
              >
                {isLoading ? (
                  <div className="p-4 text-center text-muted-foreground text-sm">
                    <Loader2 className="h-4 w-4 animate-spin mx-auto mb-1" />
                    {t('org.assignAsset.loading', 'Loading assets...')}
                  </div>
                ) : assets.length === 0 ? (
                  <div className="p-4 text-center text-muted-foreground text-sm">
                    {t('org.assignAsset.empty', 'No assets found')}
                  </div>
                ) : (
                  assets.map((asset) => {
                    const assigned = isAssetAssigned(asset.id)
                    const selected = selectedAssetId === asset.id

                    return (
                      <button
                        key={asset.id}
                        type="button"
                        role="option"
                        aria-selected={selected}
                        aria-disabled={assigned || undefined}
                        className={cn(
                          'flex w-full items-center justify-between rounded-sm p-2 text-start text-sm',
                          'focus-visible:ring-ring focus-visible:outline-hidden focus-visible:ring-2',
                          assigned ? 'cursor-not-allowed bg-muted/50 opacity-50' : 'hover:bg-muted',
                          selected && 'border border-primary/20 bg-primary/10'
                        )}
                        onClick={() => !assigned && setSelectedAssetId(asset.id)}
                      >
                        <span className="flex items-center gap-2 overflow-hidden">
                          <Box
                            className="h-4 w-4 text-muted-foreground flex-shrink-0"
                            aria-hidden
                          />
                          <span className="flex flex-col truncate">
                            <span className="font-medium truncate">{asset.name}</span>
                            <span className="text-xs text-muted-foreground">
                              {getAssetTypeLabel(asset.type, t)}
                            </span>
                          </span>
                        </span>
                        {assigned && (
                          <Badge variant="secondary" className="text-[10px] h-5">
                            {t('org.assignAsset.assigned', 'Assigned')}
                          </Badge>
                        )}
                      </button>
                    )
                  })
                )}
              </div>
              {selectedAssetId && (
                <p className="text-xs text-muted-foreground text-end">
                  {t('org.assignAsset.oneSelected', '1 asset selected')}
                </p>
              )}
            </div>

            {/* Ownership Type */}
            <div className="space-y-2">
              <Label htmlFor="assign-asset-ownership">
                {t('org.ownership.type', 'Ownership type')}
              </Label>
              <Select
                value={ownershipType}
                onValueChange={(value: AssetOwnershipType) => setOwnershipType(value)}
              >
                <SelectTrigger id="assign-asset-ownership">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <OwnershipSelectItems />
                </SelectContent>
              </Select>
            </div>
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button onClick={handleAssign} disabled={isAssigning || !selectedAssetId}>
            {isAssigning ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Plus className="h-4 w-4" />
            )}
            {t('org.assignAsset.submit', 'Assign')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
