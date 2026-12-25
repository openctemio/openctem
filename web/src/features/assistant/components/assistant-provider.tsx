'use client'

import { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react'

import { useAssistantStatus } from '../api/use-assistant'
import type { AssistantStatus } from '../types'

interface AssistantContextValue {
  /** The person can reach the window: it answers, or says what is missing. */
  available: boolean
  status: AssistantStatus | undefined
  open: boolean
  setOpen: (open: boolean) => void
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
  news: null,
  setNews: () => {},
})

/** A dialog or drawer of the page is open: the window would open under it. */
const underDialog = () =>
  !!document.querySelector(
    '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]'
  )

/**
 * Whether the assistant's window is open, for its button, the command menu and
 * the window itself. An organization that has it off never sees it; one that has
 * it on without a working model gets a window that says so.
 */
export function AssistantProvider({ children }: { children: React.ReactNode }) {
  const { data: status } = useAssistantStatus()
  const [wanted, setOpen] = useState(false)
  const available =
    status?.enabled === true || status?.reason === 'no_model' || status?.reason === 'budget'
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
    () => ({ available, status, open, setOpen, news, setNews }),
    [available, status, open, news]
  )
  return <AssistantContext.Provider value={value}>{children}</AssistantContext.Provider>
}

export const useAssistant = () => useContext(AssistantContext)
