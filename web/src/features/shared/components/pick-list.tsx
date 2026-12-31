'use client'

import { useId, type ReactNode } from 'react'

import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

import { EmptyState } from './empty-state'
import { ErrorState } from './error-state'
import { ListSearch } from './list-search'

export interface PickRow {
  key: string
  name: string
  /** What stands under the name. */
  facts?: string
  icon?: ReactNode
  /** Why this row cannot be ticked ("On the list"); shown at its end. */
  taken?: string
}

/**
 * Search, tick several, see how many: the one way to choose people (or groups)
 * from a long list inside a dialog. The caller reads the rows for `search` from
 * the server and keeps the ticks, so a tick stays while the search changes.
 */
export function PickList({
  label,
  searchPlaceholder,
  search,
  onSearch,
  rows,
  total,
  error,
  onRetry,
  chosen,
  onTick,
  disabled = false,
}: {
  /** What the list holds, for a screen reader and for a failed read. */
  label: string
  searchPlaceholder: string
  search: string
  onSearch: (value: string) => void
  /** undefined while the rows load. */
  rows: PickRow[] | undefined
  /** How many match the search in all; more than the rows shown says so. */
  total: number
  error?: unknown
  onRetry?: () => void
  chosen: ReadonlySet<string>
  onTick: (keys: string[], on: boolean) => void
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const uid = useId()
  const shown = rows ?? []
  const free = shown.filter((r) => !r.taken).map((r) => r.key)
  const allChosen = free.length > 0 && free.every((k) => chosen.has(k))
  return (
    <div className="space-y-2">
      <ListSearch
        className="sm:max-w-none"
        value={search}
        onChange={onSearch}
        placeholder={searchPlaceholder}
      />
      <div className="flex min-h-7 items-center justify-between gap-2 text-cap text-muted-foreground">
        <span aria-live="polite">
          {chosen.size > 0
            ? t('common.pick.chosen', '{count} chosen', { count: chosen.size })
            : t('common.pick.found', '{count} found', { count: total })}
        </span>
        {free.length > 1 && (
          <Button
            type="button"
            variant="link"
            size="inline"
            disabled={disabled}
            onClick={() => onTick(free, !allChosen)}
          >
            {allChosen
              ? t('common.pick.clear', 'Clear these')
              : t('common.pick.all', 'Choose these {count}', { count: free.length })}
          </Button>
        )}
      </div>
      <div
        role="group"
        aria-label={label}
        className="max-h-72 divide-y overflow-y-auto rounded-lg border"
      >
        {error && shown.length === 0 ? (
          <ErrorState title={label} error={error} onRetry={onRetry} />
        ) : !rows ? (
          <div className="space-y-2 p-3" aria-busy="true">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : shown.length === 0 ? (
          <EmptyState
            card={false}
            title={t('common.pick.none', 'Nobody found')}
            description={t('common.pick.noneHint', 'Try another name.')}
          />
        ) : (
          shown.map((row) => {
            const id = `${uid}-${row.key}`
            return (
              <label
                key={row.key}
                htmlFor={id}
                className={cn(
                  'flex min-h-13 items-center gap-3 px-3 py-2',
                  row.taken ? 'cursor-default' : 'cursor-pointer hover:bg-muted/50'
                )}
              >
                <Checkbox
                  id={id}
                  checked={chosen.has(row.key)}
                  disabled={!!row.taken || disabled}
                  onCheckedChange={(v) => onTick([row.key], v === true)}
                />
                {row.icon}
                <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                  <span className="block text-body font-medium">{row.name}</span>
                  {row.facts && (
                    <span className="block text-cap text-muted-foreground">{row.facts}</span>
                  )}
                </span>
                {row.taken && (
                  <span className="shrink-0 text-cap text-muted-foreground">{row.taken}</span>
                )}
              </label>
            )
          })
        )}
      </div>
      {total > shown.length && shown.length > 0 && (
        <p className="text-cap text-muted-foreground">
          {t('common.pick.more', 'The first {count} of {total}. Search to find others.', {
            count: shown.length,
            total,
          })}
        </p>
      )}
    </div>
  )
}
