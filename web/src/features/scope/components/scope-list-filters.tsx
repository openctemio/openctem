'use client'

/**
 * The Filters trigger of the scope lists (entries and exclusions): Kind,
 * Status and (entries) Shared provider in one popover (a bottom sheet on a phone), so the toolbar keeps at
 * most two selects (the list switcher is the other) and never scrolls sideways
 * on a phone. The trigger counts the filters applied.
 */

import { useId, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { FilterPopover } from '@/features/shared/components/filter-button'
import { ScopeTargetTypeSelect } from './scope-target-type'
import type { ScopeKind } from './scope-target-type'

export interface ScopeListFiltersProps {
  kind: string
  status: string
  onKindChange: (v: string) => void
  onStatusChange: (v: string) => void
  /** The statuses the list offers, with their labels. */
  statuses: readonly { value: string; label: string }[]
  /** The kinds the list offers (default every scope kind). */
  kinds?: ScopeKind[]
  /**
   * The shared provider filter (entries on a provider's shared addresses):
   * shown when there are providers to choose from.
   */
  provider?: string
  providers?: readonly { value: string; label: string }[]
  onProviderChange?: (v: string) => void
  /** The filters opened: the provider list loads then, not with the page. */
  onOpen?: () => void
}

/** How many of the filters are applied. */
export function scopeFilterCount(kind: string, status: string, provider?: string): number {
  const on = (v?: string) => (v && v !== 'all' ? 1 : 0)
  return on(kind) + on(status) + on(provider)
}

export function ScopeListFilters({
  kind,
  status,
  onKindChange,
  onStatusChange,
  statuses,
  kinds,
  provider,
  providers,
  onProviderChange,
  onOpen,
}: ScopeListFiltersProps) {
  const { t } = useTranslation()
  const id = useId()
  const [open, setOpen] = useState(false)
  const count = scopeFilterCount(kind, status, provider)
  const showProvider =
    !!onProviderChange && ((providers?.length ?? 0) > 0 || (!!provider && provider !== 'all'))
  return (
    <FilterPopover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (next) onOpen?.()
      }}
      title={t('common.filters', 'Filters')}
      className="md:w-72"
      activeCount={count}
      data-testid="scope-filters"
    >
      <div className="flex flex-col gap-3 p-3">
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-kind`}>{t('scope.col.kind', 'Kind')}</Label>
          <ScopeTargetTypeSelect
            id={`${id}-kind`}
            value={kind || 'all'}
            onValueChange={onKindChange}
            withAll
            only={kinds}
            className="w-full"
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-status`}>{t('scope.col.status', 'Status')}</Label>
          <Select value={status || 'all'} onValueChange={onStatusChange}>
            <SelectTrigger id={`${id}-status`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{t('scope.filter.allStatuses', 'All statuses')}</SelectItem>
              {statuses.map((s) => (
                <SelectItem key={s.value} value={s.value}>
                  {s.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {showProvider && (
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-provider`}>
              {t('scope.filter.provider', 'Shared provider')}
            </Label>
            <Select value={provider || 'all'} onValueChange={onProviderChange}>
              <SelectTrigger id={`${id}-provider`} className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t('scope.filter.anyProvider', 'Any')}</SelectItem>
                {(providers ?? []).map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}
        {count > 0 && (
          <div>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                onKindChange('all')
                onStatusChange('all')
                onProviderChange?.('all')
              }}
            >
              {t('common.clearAll', 'Clear all')}
            </Button>
          </div>
        )}
      </div>
    </FilterPopover>
  )
}
