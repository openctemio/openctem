'use client'

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'

import { useAssistantStatus } from '../api/use-assistant'
import { aboutRecord, type About } from '../lib/page-context'
import type { AssistantPage, AssistantStatus } from '../types'

interface AssistantContextValue {
  /** The person can reach the window: it answers, or says what is missing. */
  available: boolean
  status: AssistantStatus | undefined
  open: boolean
  setOpen: (open: boolean) => void
  /** The record a page asked about, new for every press. */
  subject: About | null
  askAbout: (about: About) => void
  /** What arrived while the window was closed; opening it clears this. */
  news: AssistantNews | null
  setNews: (news: AssistantNews | null) => void
}

export type AssistantNews = 'answer' | 'problem'

const AssistantContext = createContext<AssistantContextValue>({
  available: false,
  status: undefined,
  open: false,
  setOpen: () => {},
  subject: null,
  askAbout: () => {},
  news: null,
  setNews: () => {},
})

/** A dialog or drawer of the page is open: the window would open under it. */
const underDialog = () =>
  !!document.querySelector(
    '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]'
  )

const CLOSING_MS = 600

/**
 * Runs once the menu or drawer the press came from is gone and has given its
 * focus back, so the window keeps the focus it takes.
 */
function afterClosing(run: () => void) {
  const until = performance.now() + CLOSING_MS
  const look = () => {
    const closing = document.querySelector('[role="dialog"][data-state], [role="menu"][data-state]')
    if (closing && performance.now() < until) requestAnimationFrame(look)
    else setTimeout(run, 0)
  }
  requestAnimationFrame(look)
}

/**
 * Whether the assistant's window is open, for its button, the command menu and
 * the window itself. While the assistant is not switched on or no AI provider
 * is set up, nobody has it, administrators included: they set it up in the
 * settings.
 */
export function AssistantProvider({ children }: { children: React.ReactNode }) {
  const { data: status } = useAssistantStatus()
  const [wanted, setOpen] = useState(false)
  const available =
    status?.enabled === true ||
    status?.reason === 'budget' ||
    // Taken off the list while the window is open: it stays and says why, until closed.
    (wanted && status?.reason === 'no_ai_access')
  const [subject, setSubject] = useState<About | null>(null)
  const askAbout = useCallback(
    (about: About) =>
      afterClosing(() => {
        setSubject({ ...about })
        setOpen(true)
      }),
    []
  )
  const [news, setNews] = useState<AssistantNews | null>(null)
  const open = wanted && available
  // Seen as soon as the window shows (derived state, set during render).
  if (open && news) setNews(null)

  const opened = useRef(open)
  useEffect(() => {
    opened.current = open
  }, [open])

  useEffect(() => {
    if (!available) return
    const down = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === 'j' && (e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        e.preventDefault()
        if (opened.current || !underDialog()) setOpen(!opened.current)
      }
    }
    document.addEventListener('keydown', down)
    return () => document.removeEventListener('keydown', down)
  }, [available])

  const value = useMemo(
    () => ({ available, status, open, setOpen, subject, askAbout, news, setNews }),
    [available, status, open, subject, askAbout, news]
  )
  return <AssistantContext.Provider value={value}>{children}</AssistantContext.Provider>
}

export const useAssistant = () => useContext(AssistantContext)

/**
 * "Ask about this" for a page or drawer that shows one record: opens the window
 * with that record. Undefined while nobody can ask. The name is only shown to
 * the person; the type and the id are sent.
 */
export function useAskAbout(
  type: AssistantPage['type'],
  id: string | undefined,
  name?: string
): (() => void) | undefined {
  const { status, askAbout } = useAssistant()
  if (!id || status?.enabled !== true) return undefined
  return () => askAbout({ ...aboutRecord({ type, id }), name })
}
