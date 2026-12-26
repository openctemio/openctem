'use client'

/**
 * One save bar for a settings page of several sections
 * (server/docs/specs/settings-one-save-bar.md). Each section keeps its own
 * `SettingsSaveBar`: inside this scope it draws nothing and reports to the one
 * bar at the end of the scope, which saves, discards and guards all of them.
 *
 * Put it around the page's sections, tabs included, and give the tabs' panels
 * `keep`: a section that leaves the page takes its typed text with it.
 */

import {
  createContext,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from 'react'

import { SettingsSaveBarView, type SettingsSaveBarProps } from './settings-save-bar-view'

/** What the one bar shows of a section; its functions are read when used. */
export interface SaveSectionState {
  dirty: boolean
  saving: boolean
  saveDisabled: boolean
  label?: string
  /** The names of the changes, one per line (a string, so it compares by value). */
  changes: string
  error?: string | null
}

export interface SaveSection {
  save: () => void
  discard: () => void
  /** Where the section is on the page. */
  at: RefObject<HTMLElement | null>
}

interface Scope {
  report: (id: string, state: SaveSectionState, section: SaveSection) => void
  leave: (id: string) => void
}

export const SaveScopeContext = createContext<Scope | null>(null)

/** Opens the section's tab when another one is open (a press, so focus stays). */
function reveal(section: SaveSection | undefined) {
  const panel = section?.at.current?.closest<HTMLElement>('[role="tabpanel"][hidden]')
  const tab = panel?.getAttribute('aria-labelledby')
  if (tab) {
    document
      .getElementById(tab)
      ?.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))
  }
}

/** Long enough for a tab to open, or for a save to begin. */
const SETTLED_MS = 50

export function SettingsSaveScope({ children }: { children: ReactNode }) {
  const [states, setStates] = useState<Record<string, SaveSectionState>>({})
  const sections = useRef(new Map<string, SaveSection>())
  /** The sections still to save, the running one first. */
  const [queue, setQueue] = useState<string[]>([])
  /** The first of the queue has begun to save (a question may come before). */
  const began = useRef(false)

  const scope = useMemo<Scope>(
    () => ({
      report: (id, state, section) => {
        sections.current.set(id, section)
        setStates((all) => {
          const old = all[id]
          const same =
            old &&
            (Object.keys(state) as (keyof SaveSectionState)[]).every((k) => old[k] === state[k])
          return same ? all : { ...all, [id]: state }
        })
      },
      leave: (id) => {
        sections.current.delete(id)
        setStates(({ [id]: _gone, ...rest }) => rest)
        setQueue((q) => (q.includes(id) ? [] : q))
      },
    }),
    []
  )

  const start = useCallback((ids: string[]) => {
    began.current = false
    setQueue(ids)
    const section = ids[0] ? sections.current.get(ids[0]) : undefined
    if (!section) return
    section.save()
    // Nothing began: it asks or complains, so its tab has to be the open one.
    setTimeout(() => !began.current && reveal(section), SETTLED_MS)
  }, [])

  // One section at a time, so its question and its error stand alone. The next
  // begins only when the one before was saved: not after a No, nor an error.
  const head = queue[0]
  const running = head ? states[head] : undefined
  useEffect(() => {
    if (!head) return
    if (running?.saving) {
      began.current = true
      return
    }
    if (!began.current) return
    if (running?.dirty) start([])
    else start(queue.slice(1).filter((id) => states[id]?.dirty))
  }, [head, running?.saving, running?.dirty, queue, states, start])

  const dirty = Object.keys(states).filter((id) => states[id]!.dirty)
  const all = dirty.map((id) => states[id]!)
  const wrong = dirty.find((id) => states[id]!.saveDisabled)
  const counted = all.every((s) => s.changes !== '')

  const saveAll = () => {
    if (!wrong) {
      start(dirty)
      return
    }
    // Everything or nothing: go to the value that cannot be saved.
    const section = sections.current.get(wrong)
    reveal(section)
    setTimeout(() => {
      const box = section?.at.current?.parentElement
      box?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
    }, SETTLED_MS)
  }

  const props: SettingsSaveBarProps = {
    dirty: dirty.length > 0,
    saving: all.some((s) => s.saving),
    onSave: saveAll,
    onDiscard: () => {
      start([])
      for (const id of dirty) sections.current.get(id)?.discard()
    },
    changes: all.flatMap((s) => (s.changes ? s.changes.split('\n') : s.label ? [s.label] : [])),
    error: all.find((s) => s.error)?.error,
  }

  return (
    <SaveScopeContext value={scope}>
      {children}
      <SettingsSaveBarView {...props} uncounted={!counted} />
    </SaveScopeContext>
  )
}
