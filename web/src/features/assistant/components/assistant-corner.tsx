'use client'

import { useCallback, useState } from 'react'
import dynamic from 'next/dynamic'

import { useIsMobile } from '@/hooks/use-mobile'
import { useOpenedOnce } from '@/hooks/use-opened-once'
import { loadPart } from '@/lib/deployment-skew'
import { AskButton } from './ask-button'
import { useAssistant } from './assistant-provider'

// The conversation (markdown, lists, dialogs) downloads when the window first
// opens, not with every page.
const AssistantSurface = dynamic(
  () => loadPart(() => import('./assistant-surface').then((m) => m.AssistantSurface)),
  { ssr: false }
)

/**
 * The assistant in the shell: its button, and its window once opened. The
 * window stays mounted when it is closed, so the conversation, the text being
 * typed and an answer being written go on.
 */
export function AssistantCorner() {
  const { available, open } = useAssistant()
  const phone = useIsMobile()
  const opened = useOpenedOnce(open)
  // The button makes way once the window is there, not while it downloads.
  const [ready, setReady] = useState(false)
  const onReady = useCallback(() => setReady(true), [])
  if (!available) return null
  return (
    <>
      <AskButton hidden={open && ready && !phone} />
      {opened && <AssistantSurface onReady={onReady} />}
    </>
  )
}
