'use client'

import type { KeyboardEvent, ReactNode } from 'react'
import { Building2, Check, Copy, Pin, Trash2, Users } from 'lucide-react'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import type { NavPin } from '@/features/nav-pins/api/use-nav-pins'
import { formatNumber } from '@/lib/app-locale'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'
import type { SavedView } from '../api/use-saved-views'

/** A view the page ships with, as the picker lists it. */
export interface PickerView {
  key: string
  /** Already translated. */
  label: string
  /** The list with the view's own params. */
  href: string
  /** Rows in the view; zero shows nothing. */
  count: number
  /** The count is a problem to act on: in the error colour. */
  danger?: boolean
  /** The list is this view, or was derived from it. */
  current: boolean
}

export interface ViewPickerRowsProps {
  /** Name of the built-in group, e.g. "Findings views". */
  label: string
  views: PickerView[]
  mine: SavedView[]
  shared: SavedView[]
  /** The saved view the list shows. */
  activeId?: string
  /** 48 px rows whose buttons always show (a phone's sheet). */
  touch?: boolean
  isPinned: (pin: Pick<NavPin, 'kind' | 'ref'>) => boolean
  onTogglePin: (pin: Pick<NavPin, 'kind' | 'ref'>) => void
  onSelect: (view: SavedView) => void
  onDelete: (view: SavedView) => void
  onDuplicate: (view: SavedView) => void
  onSaveNew: () => void
  /** Something was chosen that leaves the picker. */
  onClose: () => void
}

const ROW = 'data-view-row'
const FOCUS = 'focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none'

/**
 * Up and Down go from view to view, Left and Right along one view's buttons,
 * Home and End to the ends. Every button is also in the Tab order.
 */
function moveFocus(e: KeyboardEvent<HTMLElement>) {
  const here = document.activeElement
  if (!(here instanceof HTMLElement)) return
  const rows = [...e.currentTarget.querySelectorAll<HTMLElement>(`[${ROW}]`)]
  const at = rows.findIndex((r) => r.contains(here))
  if (at < 0) return
  const first = (row?: HTMLElement) => row?.querySelector<HTMLElement>('a,button')
  let next: HTMLElement | null | undefined
  if (e.key === 'ArrowDown') next = first(rows[(at + 1) % rows.length])
  else if (e.key === 'ArrowUp') next = first(rows[(at - 1 + rows.length) % rows.length])
  else if (e.key === 'Home') next = first(rows[0])
  else if (e.key === 'End') next = first(rows[rows.length - 1])
  else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
    const inRow = [...rows[at].querySelectorAll<HTMLElement>('a,button')]
    const step = (e.key === 'ArrowRight') === (getComputedStyle(here).direction !== 'rtl') ? 1 : -1
    next = inRow[inRow.indexOf(here) + step]
  }
  if (!next) return
  e.preventDefault()
  next.focus()
}

/**
 * The rows of the view picker, the same in the panel and in the phone's sheet:
 * the views the page ships with and their counts, the person's own views, those
 * shared with them, and saving the list as a new view. A view's pin, and Delete
 * (its owner) or Duplicate (everyone else), are buttons of their own beside it.
 */
export function ViewPickerRows({
  label,
  views,
  mine,
  shared,
  activeId,
  touch = false,
  isPinned,
  onTogglePin,
  onSelect,
  onDelete,
  onDuplicate,
  onSaveNew,
  onClose,
}: ViewPickerRowsProps) {
  const { t } = useTranslation()

  const main = cn(
    'flex min-w-0 flex-1 cursor-pointer items-center rounded-sm text-start',
    touch ? 'min-h-12 gap-3 ps-4 pe-2 py-2 text-section font-normal' : 'gap-2 px-2 py-1.5 text-sm',
    FOCUS
  )
  const small = (quiet: boolean) =>
    cn(
      'inline-flex shrink-0 cursor-pointer items-center justify-center rounded-sm text-muted-foreground',
      touch ? 'size-11' : 'size-6 hover:bg-muted hover:text-foreground',
      // Out of sight until the row is pointed at or holds the focus; its place is kept.
      !touch &&
        quiet &&
        'opacity-0 group-focus-within/view:opacity-100 group-hover/view:opacity-100',
      FOCUS
    )
  const check = (current: boolean) => (
    <span className="flex size-4 shrink-0 items-center justify-center">
      {current && <Check className="size-4" aria-hidden />}
    </span>
  )
  const text = (name: string) => (
    <span dir="auto" className="min-w-0 flex-1 text-start break-words [unicode-bidi:isolate]">
      {name}
    </span>
  )
  const pinButton = (pin: Pick<NavPin, 'kind' | 'ref'>, name: string) => {
    const pinned = isPinned(pin)
    const title = pinned
      ? t('nav.pins.unpin', 'Unpin {name}', { name })
      : t('nav.pins.pin', 'Pin {name} to the top', { name })
    return (
      <button
        type="button"
        className={small(!pinned)}
        aria-label={title}
        title={title}
        onClick={() => onTogglePin(pin)}
      >
        <Pin className={cn('size-4', pinned && 'fill-current text-foreground')} aria-hidden />
      </button>
    )
  }
  const row = (key: string, children: ReactNode) => (
    <li
      key={key}
      {...{ [ROW]: '' }}
      className={cn(
        'group/view flex items-center rounded-sm',
        touch ? 'pe-1' : 'pe-1 focus-within:bg-hov hover:bg-hov'
      )}
    >
      {children}
    </li>
  )
  const savedRow = (view: SavedView) =>
    row(
      view.id,
      <>
        <button
          type="button"
          className={main}
          aria-current={view.id === activeId ? 'true' : undefined}
          onClick={() => {
            onClose()
            onSelect(view)
          }}
        >
          {check(view.id === activeId)}
          {text(view.name)}
          {view.shared_with_org && (
            <Building2
              className="size-3.5 shrink-0 text-muted-foreground"
              role="img"
              aria-label={t('confirm.savedView.sharedWithOrg', 'Shared with the organization')}
            />
          )}
          {view.group_name && (
            <Users
              className="size-3.5 shrink-0 text-muted-foreground"
              role="img"
              aria-label={t('confirm.savedView.sharedWith', 'Shared with {group}', {
                group: view.group_name,
              })}
            />
          )}
        </button>
        {view.is_owner ? (
          <button
            type="button"
            className={small(true)}
            aria-label={t('confirm.savedView.deleteLabel', 'Delete view {name}', {
              name: view.name,
            })}
            title={t('confirm.savedView.deleteLabel', 'Delete view {name}', { name: view.name })}
            onClick={() => {
              onClose()
              onDelete(view)
            }}
          >
            <Trash2 className="size-4" aria-hidden />
          </button>
        ) : (
          <button
            type="button"
            className={small(true)}
            aria-label={t('confirm.savedView.duplicateLabel', 'Duplicate view {name}', {
              name: view.name,
            })}
            title={t('confirm.savedView.duplicateLabel', 'Duplicate view {name}', {
              name: view.name,
            })}
            onClick={() => {
              onClose()
              onDuplicate(view)
            }}
          >
            <Copy className="size-4" aria-hidden />
          </button>
        )}
        {pinButton({ kind: 'saved_view', ref: view.id }, view.name)}
      </>
    )

  const group = (key: string, name: string, shown: boolean, rows: ReactNode) => (
    <div
      key={key}
      className={cn(
        'border-t first:border-t-0',
        touch ? 'mt-2 pt-2 first:mt-0 first:pt-0' : 'mt-1 pt-1 first:mt-0 first:pt-0'
      )}
    >
      {shown && (
        <div
          className={cn('text-cap text-muted-foreground', touch ? 'px-4 py-1' : 'px-2 py-1.5')}
          aria-hidden
        >
          {name}
        </div>
      )}
      <ul aria-label={name}>{rows}</ul>
    </div>
  )

  return (
    // The keys only move the focus between the buttons inside.
    // eslint-disable-next-line jsx-a11y/no-static-element-interactions
    <div onKeyDown={moveFocus}>
      {views.length > 0 &&
        group(
          'built-in',
          label,
          false,
          views.map((v) =>
            row(
              v.key,
              <>
                <Link
                  href={safeHref(v.href) ?? '/'}
                  className={main}
                  aria-current={v.current ? 'true' : undefined}
                  onClick={onClose}
                >
                  {check(v.current)}
                  {text(v.label)}
                  {v.count > 0 && (
                    <span
                      data-slot="view-count"
                      className={cn(
                        'shrink-0 text-cap-m tabular-nums',
                        v.danger ? 'text-destructive' : 'text-muted-foreground'
                      )}
                    >
                      {formatNumber(v.count)}
                    </span>
                  )}
                </Link>
                {pinButton({ kind: 'quick_view', ref: v.key }, v.label)}
              </>
            )
          )
        )}
      {mine.length > 0 &&
        group('mine', t('confirm.savedView.mine', 'My views'), true, mine.map(savedRow))}
      {shared.length > 0 &&
        group(
          'shared',
          t('confirm.savedView.sharedWithMyGroups', 'Shared with my groups'),
          true,
          shared.map(savedRow)
        )}
      <div className={cn('border-t', touch ? 'mt-2 pt-2' : 'mt-1 pt-1')}>
        <div {...{ [ROW]: '' }} className="flex">
          <button
            type="button"
            className={cn(main, !touch && 'hover:bg-hov')}
            onClick={() => {
              onClose()
              onSaveNew()
            }}
          >
            {t('confirm.savedView.saveCurrent', 'Save current filters as a view')}
          </button>
        </div>
      </div>
    </div>
  )
}
