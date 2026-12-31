'use client'

import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { usePathname, useSearchParams } from 'next/navigation'
import {
  ArrowLeft,
  History,
  Maximize2,
  Minimize2,
  SquarePen,
  X,
  type LucideIcon,
} from 'lucide-react'

import { Button } from '@/components/ui/button'
import { SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { useTranslation } from '@/context/i18n-provider'
import { DetailSheet } from '@/features/shared/components/detail-sheet-layout'
import { useExitMotion } from '@/hooks/use-exit-motion'
import { useIsMobile } from '@/hooks/use-mobile'
import { useMyUserId } from '@/hooks/use-my-user-id'
import { usePermissions } from '@/lib/permissions/hooks'
import { useTenant } from '@/context/tenant-provider'
import { aboutOf, suggestionsFor, type About } from '../lib/page-context'
import { lastQuestion, useAsk } from '../lib/use-ask'
import { useLargeWindow } from '../lib/window-size'
import { useAssistant } from './assistant-provider'
import { AssistantComposer } from './assistant-composer'
import { AssistantConversation } from './assistant-conversation'
import { AssistantWindow } from './assistant-window'
import { ContextLine } from './context-line'
import { ConversationList } from './conversation-list'
import { clock, reopens } from './problem-card'

function HeaderButton({
  label,
  icon: Icon,
  onClick,
}: {
  label: string
  icon: LucideIcon
  onClick: () => void
}) {
  return (
    <Button variant="ghost" size="icon-sm" aria-label={label} title={label} onClick={onClick}>
      <Icon aria-hidden />
    </Button>
  )
}

/** Whether `at` is still to come; turns false by itself when it passes. */
function useWaitUntil(at: number | undefined): boolean {
  const [passed, setPassed] = useState<number>()
  useEffect(() => {
    if (!at) return
    const id = setTimeout(() => setPassed(at), Math.min(Math.max(at - Date.now(), 0), 2 ** 31 - 1))
    return () => clearTimeout(id)
  }, [at])
  return at !== undefined && passed !== at
}

/** The assistant of one person in one organization: another one starts empty. */
export function AssistantSurface({ onReady }: { onReady: () => void }) {
  const { currentTenant } = useTenant()
  const userId = useMyUserId()
  const owner = currentTenant?.id && userId ? `${currentTenant.id}/${userId}` : null
  useLayoutEffect(onReady, [onReady])
  return <OwnedSurface key={owner ?? ''} owner={owner} />
}

/**
 * The conversation and what is around it: a window above the page, on a phone
 * the shared sheet from below. It lives on while it is closed.
 */
function OwnedSurface({ owner }: { owner: string | null }) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const phone = useIsMobile()
  const { status, open, setOpen, subject, setNews } = useAssistant()
  const { can } = usePermissions()
  const chat = useAsk(owner)
  const [large, toggleLarge] = useLargeWindow()
  const [view, setView] = useState<'chat' | 'list'>('chat')
  const [draft, setDraft] = useState('')
  const input = useRef<HTMLTextAreaElement>(null)
  const frame = useRef<HTMLElement>(null)
  const shows = useExitMotion(open, frame)
  const search = useSearchParams()
  const here = aboutOf(pathname, new URLSearchParams(search?.toString()))
  // The page the window was opened on, until the person takes another one or
  // none. The state is set during render, so no frame shows the page before.
  const [pinned, setPinned] = useState<About | null>(subject ?? here)
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) setPinned(here)
  }
  // "Ask about this" on a record: the window is about that one.
  const [asked, setAsked] = useState(subject)
  if (subject !== asked) {
    setAsked(subject)
    if (subject) {
      setPinned(subject)
      setView('chat')
    }
  }
  // The filter of the same list is followed.
  const about = pinned?.place === here.place ? { ...here, name: pinned.name } : pinned

  // What was open and unanswered before a reload. Before the first frame, so
  // the window never shows an empty conversation first.
  const { restore } = chat
  const restored = useRef<string | null>(null)
  useLayoutEffect(() => {
    if (!open || !owner || restored.current === owner) return
    restored.current = owner
    const question = restore()
    if (question) setDraft(question)
  }, [open, owner, restore])

  const retryAt = chat.problem?.retryAt
  const waits = useWaitUntil(retryAt)
  const closed =
    status?.reason === 'budget'
      ? (reopens(t, { resetsAt: status.resets_at }) ??
        (status.own_limit
          ? t('assistant.card.ownBudget.title', 'Organization AI limit used up')
          : t('assistant.card.budget.title', 'The AI budget is used up')))
      : waits && retryAt
        ? t('assistant.again.short', 'Ask again from {time}', { time: clock(retryAt) })
        : undefined
  const canAsk = status?.enabled === true || status?.reason === 'budget'

  // The window takes the focus when it opens; its button gets it back.
  useEffect(() => {
    if (phone || !open) return
    const box = input.current
    ;(box && !box.disabled ? box : frame.current)?.focus({ preventScroll: true })
  }, [open, phone, subject])

  // An answer that ends while the window is closed shows on the button.
  const { running, problem } = chat
  const wrote = useRef(false)
  useEffect(() => {
    if (wrote.current && !running && !open) setNews(problem ? 'problem' : 'answer')
    wrote.current = running !== null
  }, [running, problem, open, setNews])

  // A phone's sheet covers the page: it makes way when a link opens one.
  const address = `${pathname}?${search?.toString() ?? ''}`
  const shown = useRef(address)
  useEffect(() => {
    if (shown.current !== address && phone && open) setOpen(false)
    shown.current = address
  }, [address, phone, open, setOpen])

  const send = (question: string) => {
    setView('chat')
    setDraft('')
    const { record, filter } = about ?? {}
    void chat.send(
      question,
      record ? { page: record } : filter?.query ? { filter: filter.query } : {}
    )
  }
  const startOver = () => {
    chat.reset()
    setPinned(here)
    setView('chat')
    input.current?.focus()
  }

  const title =
    view === 'list' ? t('assistant.conversations', 'Conversations') : t('assistant.ask', 'Ask')
  const header = (
    <div className="flex h-8 items-center gap-1">
      {view === 'list' && (
        <HeaderButton
          label={t('common.back', 'Back')}
          icon={ArrowLeft}
          onClick={() => setView('chat')}
        />
      )}
      {!phone ? (
        <h2 className="min-w-0 flex-1 truncate text-sm font-semibold">{title}</h2>
      ) : (
        <>
          <SheetTitle className="min-w-0 flex-1 truncate text-sm font-semibold">{title}</SheetTitle>
          <SheetDescription className="sr-only">
            {t('assistant.about', 'It reads only what you can open, and changes nothing.')}
          </SheetDescription>
        </>
      )}
      {view === 'chat' && (
        <>
          <HeaderButton
            label={t('assistant.conversations', 'Conversations')}
            icon={History}
            onClick={() => setView('list')}
          />
          {chat.messages.length > 0 && (
            <HeaderButton
              label={t('assistant.new', 'New conversation')}
              icon={SquarePen}
              onClick={startOver}
            />
          )}
        </>
      )}
      {!phone && (
        <HeaderButton
          label={large ? t('assistant.smaller', 'Smaller') : t('assistant.larger', 'Larger')}
          icon={large ? Minimize2 : Maximize2}
          onClick={toggleLarge}
        />
      )}
      <HeaderButton label={t('common.close', 'Close')} icon={X} onClick={() => setOpen(false)} />
    </div>
  )

  const body =
    view === 'list' ? (
      <ConversationList
        current={chat.conversationId}
        onOpen={(id) => {
          setView('chat')
          setPinned(here)
          void chat.open(id)
        }}
        onDeleted={(id) => {
          if (id === undefined || id === chat.conversationId) chat.reset()
        }}
      />
    ) : (
      <AssistantConversation
        chat={chat}
        status={status}
        page={about?.page ?? 'default'}
        suggestions={suggestionsFor(about?.page ?? 'default', can)}
        onAsk={send}
        onAgain={send}
      />
    )

  const composer =
    view === 'chat' && canAsk ? (
      <>
        {!closed && (
          <ContextLine
            about={about}
            here={here}
            onRemove={() => setPinned(null)}
            onUse={() => setPinned(here)}
          />
        )}
        <AssistantComposer
          ref={input}
          value={draft}
          onChange={setDraft}
          running={chat.running !== null}
          onSend={send}
          onStop={chat.stop}
          onEditLast={() => lastQuestion(chat.messages)}
          closed={closed}
        />
      </>
    ) : null

  if (phone) {
    return (
      <DetailSheet
        open={open}
        onOpenChange={setOpen}
        width="lg"
        className="assistant-sheet"
        header={header}
        footer={composer}
        initialFocus={() => null}
      >
        {body}
      </DetailSheet>
    )
  }
  if (!shows) return null
  return (
    <AssistantWindow
      ref={frame}
      open={open}
      large={large}
      header={header}
      footer={composer}
      onClose={() => setOpen(false)}
    >
      {body}
    </AssistantWindow>
  )
}
