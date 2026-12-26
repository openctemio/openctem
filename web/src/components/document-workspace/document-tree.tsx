'use client'

/**
 * Folders that fold, with their files and the state of each in words. It
 * knows nothing about what the files are: folders, files, states and actions
 * come from outside. A folder shows 50 files and then "Show more"; while a
 * search is on, every folder is open. Up and Down move between the rows.
 */

import { useState, type KeyboardEvent, type ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { STATUS_TONE_TEXT } from '@/lib/status-colors'
import { cn } from '@/lib/utils'
import { toDisplayText } from '@/lib/untrusted-text'

export type StateTone = 'muted' | 'warning' | 'destructive'

export interface TreeFile {
  id: string
  folderId: string
  name: string
  state?: { label: string; tone: StateTone }
}

export interface TreeFolder {
  id: string
  name: string
  /** Beside the name while open: who may read it. */
  note?: string
  /** Beside the name while folded, after the number of files: "3 waiting". */
  foldedNote?: string
  /** Set the folder apart: it is off, rejected or waits itself. */
  state?: { label: string; tone: StateTone }
}

const TONE: Record<StateTone, string> = {
  muted: 'text-muted-foreground',
  warning: STATUS_TONE_TEXT.accepted,
  destructive: 'text-destructive',
}

export function StateWord({ state }: { state: { label: string; tone: StateTone } }) {
  return <span className={cn('shrink-0 text-cap', TONE[state.tone])}>{state.label}</span>
}

const PAGE = 50
/** Above this many files, only the folder of the open file starts open. */
const OPEN_ALL = 50

function step(e: KeyboardEvent<HTMLElement>) {
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
  const rows = [...e.currentTarget.querySelectorAll<HTMLElement>('[data-tree-row]')]
  const at = rows.indexOf(document.activeElement as HTMLElement)
  if (at === -1) return
  e.preventDefault()
  rows[at + (e.key === 'ArrowDown' ? 1 : -1)]?.focus()
}

export function DocumentTree({
  label,
  folders,
  files,
  activeId,
  onOpen,
  searching = false,
  folderMenu,
}: {
  label: string
  folders: readonly TreeFolder[]
  files: readonly TreeFile[]
  activeId: string | null
  onOpen: (id: string) => void
  searching?: boolean
  folderMenu?: (folder: TreeFolder) => ReactNode
}) {
  const { t } = useTranslation()
  const [toggled, setToggled] = useState<Record<string, boolean>>({})
  const [shown, setShown] = useState<Record<string, number>>({})
  const activeFolder = files.find((f) => f.id === activeId)?.folderId
  const byFolder = new Map<string, TreeFile[]>()
  for (const f of files) byFolder.set(f.folderId, [...(byFolder.get(f.folderId) ?? []), f])

  return (
    <nav aria-label={label} onKeyDown={step} className="min-w-0">
      <ul className="grid gap-2">
        {folders.map((folder) => {
          const inside = byFolder.get(folder.id) ?? []
          if (searching && inside.length === 0) return null
          const open =
            searching ||
            (toggled[folder.id] ?? (files.length <= OPEN_ALL || folder.id === activeFolder))
          const limit = shown[folder.id] ?? PAGE
          // The open file is always in view, also beyond the first 50.
          const rows = inside.filter((f, i) => i < limit || f.id === activeId)
          const left = inside.length - rows.length
          const count = t(
            'components.documents.files',
            '{count, plural, one {# file} other {# files}}',
            {
              count: inside.length,
            }
          )
          return (
            <li key={folder.id} className="min-w-0">
              <div className="flex items-center gap-1 pe-1">
                <button
                  type="button"
                  data-tree-row
                  aria-expanded={open}
                  disabled={searching}
                  onClick={() => setToggled((s) => ({ ...s, [folder.id]: !open }))}
                  className="flex h-8 min-w-0 flex-1 cursor-pointer items-center gap-1.5 rounded-md px-1.5 text-start outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-default pointer-coarse:h-11"
                >
                  <ChevronRight
                    aria-hidden
                    className={cn('size-4 shrink-0 transition-transform', open && 'rotate-90')}
                  />
                  <span className="min-w-0 flex-1 truncate text-body font-semibold">
                    {toDisplayText(folder.name)}
                  </span>
                  {folder.state ? (
                    <StateWord state={folder.state} />
                  ) : (
                    <span className="shrink-0 text-cap text-muted-foreground">
                      {open && !searching
                        ? folder.note
                        : [count, !searching && folder.foldedNote].filter(Boolean).join(', ')}
                    </span>
                  )}
                </button>
                {folderMenu?.(folder)}
              </div>
              {open && (
                <ul className="mt-0.5">
                  {rows.map((f) => {
                    const active = f.id === activeId
                    return (
                      <li key={f.id}>
                        <button
                          type="button"
                          data-tree-row
                          aria-current={active ? 'true' : undefined}
                          onClick={() => onOpen(f.id)}
                          className={cn(
                            'flex h-8 w-full min-w-0 cursor-pointer items-center gap-2 rounded-md ps-7 pe-2 text-start text-body outline-none focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:h-11',
                            active ? 'bg-accent font-semibold' : 'hover:bg-accent'
                          )}
                        >
                          <span className="min-w-0 flex-1 truncate">{toDisplayText(f.name)}</span>
                          {f.state && <StateWord state={f.state} />}
                        </button>
                      </li>
                    )
                  })}
                  {inside.length === 0 && (
                    <li className="ps-7 text-cap text-muted-foreground">
                      {t('components.documents.noFiles', 'No files yet')}
                    </li>
                  )}
                  {left > 0 && (
                    <li className="ps-6">
                      <Button
                        variant="ghost"
                        size="sm"
                        data-tree-row
                        onClick={() => setShown((s) => ({ ...s, [folder.id]: limit + PAGE }))}
                      >
                        {t('components.documents.showMore', 'Show {count} more, {left} left', {
                          count: Math.min(PAGE, left),
                          left,
                        })}
                      </Button>
                    </li>
                  )}
                </ul>
              )}
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
