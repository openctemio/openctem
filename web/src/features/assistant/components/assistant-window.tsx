'use client'

import { useEffect, useRef, type ReactNode, type RefObject } from 'react'

import {
  CORNER_BUTTON,
  CORNER_EDGE,
  useCornerLift,
  useCornerRoom,
} from '@/components/ui/corner-clearance'
import { useTranslation } from '@/context/i18n-provider'

const WIDTH = 400
const LARGE_WIDTH = 720
const HEIGHT = 600
const TOP_BAR = 48

/**
 * The assistant's window: it floats in the lower right corner above the page,
 * which keeps its width and stays usable. Dialogs, drawers and menus of the
 * page lie above it. It grows out of its button and goes back into it
 * (globals.css, "The assistant's window").
 */
export function AssistantWindow({
  ref,
  open,
  large,
  header,
  footer,
  onClose,
  children,
}: {
  ref: RefObject<HTMLElement | null>
  /** False while it is on its way out: seen, but out of reach. */
  open: boolean
  large: boolean
  header: ReactNode
  footer: ReactNode
  onClose: () => void
  children: ReactNode
}) {
  const { t } = useTranslation()
  const width = large ? LARGE_WIDTH : WIDTH
  const lift = useCornerLift(width)
  useCornerRoom(width)
  // The centre of the button, which may stand lower: a bar can touch the wide
  // window alone.
  const buttonLift = useCornerLift(CORNER_BUTTON)
  const centre = CORNER_BUTTON / 2
  // A control that goes away when it is pressed (a suggested question, Back)
  // would drop the focus on the page, and Escape with it: the window keeps it.
  const focused = useRef<Element | null>(null)
  useEffect(() => {
    if (!focused.current || focused.current.isConnected) return
    focused.current = null
    if (document.activeElement !== document.body) return
    const box = ref.current?.querySelector<HTMLElement>('textarea:enabled')
    ;(box ?? ref.current)?.focus({ preventScroll: true })
  })
  // Under the top bar, with the same distance above as below.
  const room = `calc(100dvh - ${TOP_BAR + 2 * CORNER_EDGE + lift}px)`
  return (
    <section
      ref={ref}
      tabIndex={-1}
      aria-label={t('assistant.ask', 'Ask')}
      data-slot="assistant-window"
      data-state={open ? 'open' : 'closed'}
      inert={!open}
      aria-hidden={!open || undefined}
      data-size={large ? 'large' : 'normal'}
      className="fixed right-4 z-40 flex max-w-[calc(100vw-2rem)] flex-col overflow-hidden rounded-dialog border bg-background shadow-overlay outline-none print:hidden"
      style={{
        width,
        bottom: CORNER_EDGE + lift,
        height: large ? room : `min(${HEIGHT}px, ${room})`,
        transformOrigin: `calc(100% - ${centre}px) calc(100% - ${centre + buttonLift - lift}px)`,
      }}
      onFocus={(e) => {
        focused.current = e.target
      }}
      onKeyDown={(e) => {
        // Escape closes and never stops an answer: it goes on. An open menu or
        // dialog has taken its own Escape already.
        if (e.key !== 'Escape' || e.defaultPrevented) return
        // The page's own Escape (clear the selected rows) is not meant.
        e.preventDefault()
        onClose()
      }}
    >
      <div className="shrink-0 border-b px-4 py-2">{header}</div>
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 py-4">{children}</div>
      {footer && <div className="shrink-0 border-t px-4">{footer}</div>}
    </section>
  )
}
