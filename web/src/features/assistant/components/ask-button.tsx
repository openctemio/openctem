'use client'

import { useEffect, useRef, useState } from 'react'

import { CORNER_BUTTON, useCornerLift, useCornerRoom } from '@/components/ui/corner-clearance'
import { Button } from '@/components/ui/button'
import { returnFocusTo } from '@/components/ui/focus-return'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { cn } from '@/lib/utils'
import { useSteppedAside } from '../lib/use-stepped-aside'
import { AskMark } from './ask-mark'
import { useAssistant } from './assistant-provider'

/**
 * The round button in the lower right corner that opens the assistant. The
 * window takes its place, and the button fades; on a phone it stays under the
 * sheet, and steps aside while the page is read downwards.
 */
export function AskButton({ hidden }: { hidden: boolean }) {
  const { t } = useTranslation()
  const { open, news } = useAssistant()
  const button = useRef<HTMLButtonElement>(null)
  const wasOpen = useRef(open)

  // Focus comes back here unless the person is already somewhere on the page.
  useEffect(() => {
    if (wasOpen.current && !open) {
      const at = document.activeElement
      const left = !at || at === document.body || at.closest('[data-slot="assistant-window"]')
      if (left) returnFocusTo(button.current)
    }
    wasOpen.current = open
  }, [open])

  const label =
    news === 'answer'
      ? t('assistant.askReady', 'Ask, answer ready')
      : news === 'problem'
        ? t('assistant.askProblem', 'Ask, no answer')
        : t('assistant.ask', 'Ask')
  return (
    <>
      {/* Said once, when an answer arrives while the window is closed. */}
      <span role="status" className="sr-only">
        {news ? label : ''}
      </span>
      <Corner button={button} hidden={hidden} label={label} news={!!news} />
    </>
  )
}

/**
 * Whether the button's label shows. When the window closes, the focus comes back
 * to the button and the pointer may still rest on it; nobody asked for the label
 * then. It waits until the pointer has been elsewhere or the focus has left.
 */
function useLabel(open: boolean, button: React.RefObject<HTMLButtonElement | null>) {
  const [shown, setShown] = useState(false)
  const quiet = useRef(false)
  if (open && shown) setShown(false)
  useEffect(() => {
    if (open) {
      quiet.current = true
      return
    }
    const elsewhere = (e: PointerEvent) => {
      if (!button.current?.contains(e.target as Node)) quiet.current = false
    }
    document.addEventListener('pointermove', elsewhere)
    return () => document.removeEventListener('pointermove', elsewhere)
  }, [open, button])
  return {
    shown,
    onOpenChange: (next: boolean) => setShown(next && !quiet.current),
    onBlur: () => {
      if (!open) quiet.current = false
    },
  }
}

function Corner({
  button,
  hidden,
  label,
  news,
}: {
  button: React.RefObject<HTMLButtonElement | null>
  hidden: boolean
  label: string
  news: boolean
}) {
  const lift = useCornerLift(CORNER_BUTTON)
  useCornerRoom(CORNER_BUTTON)
  const { open, setOpen } = useAssistant()
  const tip = useLabel(open, button)
  const phone = useIsMobile()
  const aside = useSteppedAside(phone && !news && !open)
  return (
    <Tooltip open={tip.shown} onOpenChange={tip.onOpenChange}>
      <TooltipTrigger asChild>
        <Button
          ref={button}
          size="icon-corner"
          className={cn(
            'fixed right-4 z-40 shadow-overlay transition-[opacity,translate] duration-(--dur-fast) motion-reduce:transition-none print:hidden',
            // The keyboard still finds it.
            aside &&
              'pointer-events-none translate-y-4 opacity-0 focus-visible:pointer-events-auto focus-visible:translate-y-0 focus-visible:opacity-100'
          )}
          style={{
            bottom: `calc(max(1rem, env(safe-area-inset-bottom)) + ${lift}px)`,
            visibility: hidden ? 'hidden' : undefined,
          }}
          aria-label={label}
          aria-haspopup="dialog"
          aria-keyshortcuts="Meta+J Control+J"
          data-slot="ask-button"
          data-covered={hidden || undefined}
          data-aside={aside || undefined}
          onBlur={tip.onBlur}
          onClick={() => setOpen(true)}
        >
          <AskMark className="size-7" />
          {news && (
            <span
              aria-hidden
              data-slot="ask-news"
              className="absolute top-0 right-0 size-3 rounded-full border-2 border-background bg-destructive"
            />
          )}
        </Button>
      </TooltipTrigger>
      {/* Off the page at once with the window: it would fade out over it. */}
      {!open && <TooltipContent side="left">{label}</TooltipContent>}
    </Tooltip>
  )
}
