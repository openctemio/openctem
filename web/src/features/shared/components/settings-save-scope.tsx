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
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from 'react'
import { flushSync } from 'react-dom'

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
  /** True once the section is stored; false after an error or a No. */
  save: () => Promise<boolean>
  discard: () => void
  /** False when something is missing; the section then shows it at its fields. */
  check: () => boolean
  /** Where the section is on the page. */
  at: RefObject<HTMLElement | null>
}

interface Scope {
  report: (id: string, state: SaveSectionState, section: SaveSection) => void
  leave: (id: string) => void
}

export const SaveScopeContext = createContext<Scope | null>(null)

/**
 * Opens the section's tab when another one is open (a press, so focus stays).
 * The panel is on the page when this returns.
 */
function reveal(section: SaveSection | undefined) {
  const panel = section?.at.current?.closest<HTMLElement>('[role="tabpanel"][hidden]')
  const tab = panel?.getAttribute('aria-labelledby')
  if (!tab) return
  flushSync(() => {
    document
      .getElementById(tab)
      ?.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))
  })
}

export function SettingsSaveScope({ children }: { children: ReactNode }) {
  const [states, setStates] = useState<Record<string, SaveSectionState>>({})
  const sections = useRef(new Map<string, SaveSection>())
  const latest = useRef(states)
  useLayoutEffect(() => {
    latest.current = states
  })
  /** The section being saved. A new object per Save, so an old answer is ignored. */
  const [turn, setTurn] = useState<{ id?: string } | null>(null)
  const current = useRef(turn)
  const begin = useCallback((next: { id?: string } | null) => {
    current.current = next
    setTurn(next)
  }, [])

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
        // Its answer will not come.
        if (current.current?.id === id) begin(null)
      },
    }),
    [begin]
  )

  const dirty = Object.keys(states).filter((id) => states[id]!.dirty)
  const all = dirty.map((id) => states[id]!)
  const counted = all.every((s) => s.changes !== '')

  /** Everything or nothing: is a value wrong, go to it. */
  const goToWrong = (): boolean => {
    let wrong: string | undefined
    flushSync(() => {
      wrong = dirty.find(
        (id) => states[id]!.saveDisabled || sections.current.get(id)?.check() === false
      )
    })
    if (!wrong) return false
    const section = sections.current.get(wrong)
    reveal(section)
    const box = section?.at.current?.parentElement
    box?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus()
    return true
  }

  // One section at a time, so its question and its error stand alone. The next
  // begins only when the one before says that it is stored.
  const saveAll = async () => {
    if (current.current || goToWrong()) return
    const mine: { id?: string } = {}
    begin(mine)
    for (const id of dirty) {
      const section = sections.current.get(id)
      if (!section || !latest.current[id]?.dirty) continue
      mine.id = id
      const saved = await section.save()
      if (current.current !== mine) return
      if (!saved) {
        reveal(section)
        break
      }
    }
    begin(null)
  }

  const props: SettingsSaveBarProps = {
    dirty: dirty.length > 0,
    saving: turn !== null || all.some((s) => s.saving),
    onSave: saveAll,
    onDiscard: () => {
      begin(null)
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
