'use client'

import { useEffect, useRef } from 'react'

import { CORNER_BUTTON, useCornerLift, useCornerRoom } from '@/components/ui/corner-clearance'
import { Button } from '@/components/ui/button'
import { returnFocusTo } from '@/components/ui/focus-return'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { useTranslation } from '@/context/i18n-provider'
import { AskMark } from './ask-mark'
import { useAssistant } from './assistant-provider'

/**
 * The round button in the lower right corner that opens the assistant. The
 * window takes its place, and the button fades; on a phone it stays under the
 * sheet.
 */
export function AskButton({ hidden }: { hidden: boolean }) {
  const { t } = useTranslation()
  const { open, setOpen, news } = useAssistant()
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
      <Corner
        button={button}
        hidden={hidden}
        label={label}
        news={!!news}
        onOpen={() => setOpen(true)}
      />
    </>
  )
}

function Corner({
  button,
  hidden,
  label,
  news,
  onOpen,
}: {
  button: React.RefObject<HTMLButtonElement | null>
  hidden: boolean
  label: string
  news: boolean
  onOpen: () => void
}) {
  const lift = useCornerLift(CORNER_BUTTON)
  useCornerRoom(CORNER_BUTTON)
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          ref={button}
          size="icon-corner"
          className="fixed right-4 z-40 shadow-overlay print:hidden"
          style={{
            bottom: `calc(max(1rem, env(safe-area-inset-bottom)) + ${lift}px)`,
            visibility: hidden ? 'hidden' : undefined,
          }}
          aria-label={label}
          aria-haspopup="dialog"
          aria-keyshortcuts="Meta+J Control+J"
          data-slot="ask-button"
          data-covered={hidden || undefined}
          onClick={onOpen}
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
      <TooltipContent side="left">{label}</TooltipContent>
    </Tooltip>
  )
}
