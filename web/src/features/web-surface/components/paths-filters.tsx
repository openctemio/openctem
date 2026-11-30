'use client'

/**
 * The filters of an origin's Paths tab: one Filters button joined to the
 * search (a popover from `md`, a bottom sheet on a phone) and, under the
 * toolbar, one chip per filter in force, each named in plain words with its
 * own remove button, and Clear filters. The default (static files hidden) is
 * a chip like any other, so nothing is ever hidden without saying so.
 */

import { useId, useState } from 'react'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { FilterPopover } from '@/features/shared/components/filter-button'
import { FilterChipsRow } from '@/features/shared/components/filter-chips-row'
import { RemovableFilterChip } from '@/features/shared/components/removable-filter-chip'
import {
  NO_PATH_FILTERS,
  PATH_METHODS,
  activePathFilters,
  withoutPathFilter,
  type PathFilterKey,
  type PathFilters,
  type PathScope,
} from '../lib/web-paths-url'

type T = ReturnType<typeof useTranslation>['t']

/** A filter in force as a sentence ("Static files hidden", "Method: POST"). */
export function pathFilterText(t: T, key: PathFilterKey, f: PathFilters): string {
  switch (key) {
    case 'hideStatic':
      return t('attackSurface.paths.chip.hideStatic', 'Static files hidden')
    case 'hide4xx':
      return t('attackSurface.paths.chip.hide4xx', '4xx answers hidden')
    case 'withFindings':
      return t('attackSurface.paths.chip.withFindings', 'Only paths with findings')
    case 'hideGone':
      return t('attackSurface.paths.chip.hideGone', 'Paths not seen for 30 days hidden')
    case 'scope':
      return f.scope === 'out'
        ? t('attackSurface.paths.chip.outOfScope', 'Only out of scope')
        : t('attackSurface.paths.chip.inScope', 'Only in scope')
    case 'method':
      return t('attackSurface.paths.chip.method', 'Method: {method}', { method: f.method })
    case 'q':
      return t('attackSurface.paths.chip.search', 'Path contains "{text}"', { text: f.q })
  }
}

/** The filter fields, behind the toolbar's one Filters button. */
export function PathsFilterButton({
  filters,
  onFilters,
}: {
  /** The filters without the search (the search box owns it). */
  filters: PathFilters
  onFilters: (f: PathFilters) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [open, setOpen] = useState(false)
  const set = (patch: Partial<PathFilters>) => onFilters({ ...filters, ...patch })
  const count = activePathFilters({ ...filters, q: '' }).length
  const toggles: { key: 'hideStatic' | 'hide4xx' | 'withFindings'; label: string }[] = [
    {
      key: 'hideStatic',
      label: t(
        'attackSurface.paths.filter.hideStaticLong',
        'Hide static files (styles, images, fonts)'
      ),
    },
    { key: 'hide4xx', label: t('attackSurface.paths.filter.hide4xx', 'Hide 4xx answers') },
    {
      key: 'withFindings',
      label: t('attackSurface.paths.filter.withFindings', 'Only with findings'),
    },
  ]
  return (
    <FilterPopover
      open={open}
      onOpenChange={setOpen}
      title={t('common.filters', 'Filters')}
      className="md:w-80"
      activeCount={count}
      data-testid="paths-filters"
    >
      <div className="flex flex-col gap-3 p-3">
        {toggles.map(({ key, label }) => (
          <div key={key} className="flex items-center justify-between gap-3">
            <Label htmlFor={`${id}-${key}`} className="font-normal">
              {label}
            </Label>
            <Switch
              id={`${id}-${key}`}
              checked={filters[key]}
              onCheckedChange={(v) => set({ [key]: v })}
            />
          </div>
        ))}
        <div className="flex items-center justify-between gap-3">
          <Label htmlFor={`${id}-gone`} className="font-normal">
            {t('attackSurface.paths.filter.includeGone', 'Show paths not seen for 30 days')}
          </Label>
          <Switch
            id={`${id}-gone`}
            checked={filters.includeGone}
            onCheckedChange={(v) => set({ includeGone: v })}
          />
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-scope`}>{t('attackSurface.paths.filter.scope', 'Scope')}</Label>
          <Select
            value={filters.scope || 'all'}
            onValueChange={(v) => set({ scope: (v === 'all' ? '' : v) as PathScope })}
          >
            <SelectTrigger id={`${id}-scope`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">
                {t('attackSurface.paths.filter.anyScope', 'In and out of scope')}
              </SelectItem>
              <SelectItem value="in">
                {t('attackSurface.paths.filter.inScope', 'In scope')}
              </SelectItem>
              <SelectItem value="out">
                {t('attackSurface.paths.filter.outOfScope', 'Out of scope')}
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor={`${id}-method`}>{t('attackSurface.paths.filter.method', 'Method')}</Label>
          <Select
            value={filters.method || 'all'}
            onValueChange={(v) => set({ method: v === 'all' ? '' : v })}
          >
            <SelectTrigger id={`${id}-method`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">
                {t('attackSurface.paths.filter.anyMethod', 'Any method')}
              </SelectItem>
              {PATH_METHODS.map((m) => (
                <SelectItem key={m} value={m}>
                  {m}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
    </FilterPopover>
  )
}

/**
 * The filters in force, as chips under the toolbar. `onFilters` gets the
 * filters with one removed; `onClearAll` clears every filter and the search.
 */
export function PathsFilterChips({
  filters,
  onRemove,
  onClearAll,
}: {
  filters: PathFilters
  onRemove: (next: PathFilters, key: PathFilterKey) => void
  onClearAll: () => void
}) {
  const { t } = useTranslation()
  const active = activePathFilters(filters)
  if (active.length === 0) return null
  return (
    <FilterChipsRow
      label={t('attackSurface.paths.activeFilters', 'Filters in force')}
      onClearAll={active.length > 1 ? onClearAll : undefined}
      chips={active.map((key) => {
        const text = pathFilterText(t, key, filters)
        return (
          <RemovableFilterChip
            key={key}
            text={text}
            onRemove={() => onRemove(withoutPathFilter(filters, key), key)}
            removeLabel={t('attackSurface.paths.removeFilter', 'Remove filter {filter}', {
              filter: text,
            })}
            data-testid={`paths-chip-${key}`}
          />
        )
      })}
    />
  )
}

export { NO_PATH_FILTERS }
