'use client'

/**
 * Write, Split and Preview of one Markdown text. In Split both panes scroll
 * together; Split is offered only where each pane has room.
 */

import { useDeferredValue, useEffect, useRef, useState, type ReactNode, type Ref } from 'react'
import dynamic from 'next/dynamic'
import {
  Bold,
  Code,
  Heading,
  Italic,
  Link as LinkIcon,
  List,
  Redo2,
  Table as TableIcon,
  Undo2,
  type LucideIcon,
} from 'lucide-react'

import { IconButton } from '@/components/ui/icon-button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { ViewSwitcher } from '@/features/shared/components/view-switcher'
import { loadPart } from '@/lib/deployment-skew'
import type { MarkdownCommandId } from '@/lib/markdown-commands'
import { cn } from '@/lib/utils'

import type { CodeEditorHandle } from './code-editor'
import { scrollTogether } from './lib/scroll-together'
import { TextPreview } from './text-preview'
import { useCalm } from './lib/use-calm'

const CodeEditor = dynamic(() => loadPart(() => import('./code-editor')), {
  ssr: false,
  loading: () => (
    <div className="grid content-start gap-2 p-4" aria-hidden>
      <Skeleton className="h-4 w-2/3" />
      <Skeleton className="h-4 w-1/2" />
    </div>
  ),
})

export type EditorMode = 'write' | 'split' | 'preview'

interface Tool {
  id: MarkdownCommandId
  icon: LucideIcon
  labelKey: string
  label: string
  /** Also on a phone. */
  small?: boolean
}

const TOOLS: Tool[] = [
  { id: 'heading', icon: Heading, labelKey: 'heading', label: 'Heading', small: true },
  { id: 'bold', icon: Bold, labelKey: 'bold', label: 'Bold', small: true },
  { id: 'italic', icon: Italic, labelKey: 'italic', label: 'Italic' },
  { id: 'bulletList', icon: List, labelKey: 'bulletList', label: 'Bulleted list', small: true },
  { id: 'table', icon: TableIcon, labelKey: 'table', label: 'Table' },
  { id: 'link', icon: LinkIcon, labelKey: 'link', label: 'Link' },
  { id: 'code', icon: Code, labelKey: 'code', label: 'Inline code' },
]

/** The narrowest pane in which a text is still comfortable to write or read. */
export const MIN_PANE = 360

export interface DocumentEditorProps {
  /** Another document or a replaced text: the editor starts again. */
  docKey: string
  initialText: string
  onChange: (text: string) => void
  label: string
  placeholder?: string
  readOnly?: boolean
  autoFocus?: boolean
  /** Keys such as "Mod-s". */
  shortcuts?: Record<string, () => void>
  mode: EditorMode
  onMode: (mode: EditorMode) => void
  /** Above the toolbar: a reason, a conflict, a text to take back. */
  banner?: ReactNode
  /** Under an empty text: templates. */
  whenEmpty?: ReactNode
  ref?: Ref<CodeEditorHandle>
}

export function DocumentEditor({
  docKey,
  initialText,
  onChange,
  label,
  placeholder,
  readOnly = false,
  autoFocus,
  shortcuts,
  mode,
  onMode,
  banner,
  whenEmpty,
  ref,
}: DocumentEditorProps) {
  const { t } = useTranslation()
  const box = useRef<HTMLDivElement>(null)
  const pane = useRef<HTMLDivElement>(null)
  const [handle, setHandle] = useState<CodeEditorHandle | null>(null)
  const [width, setWidth] = useState(0)
  const [text, setText] = useState(initialText)
  const [can, setCan] = useState({ undo: false, redo: false })
  const shownText = useDeferredValue(text)
  const show = useCalm(setText, docKey)

  const [seenKey, setSeenKey] = useState(docKey)
  if (seenKey !== docKey) {
    setSeenKey(docKey)
    setText(initialText)
    setCan({ undo: false, redo: false })
  }

  useEffect(() => {
    const el = box.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => setWidth(el.clientWidth))
    ro.observe(el)
    setWidth(el.clientWidth)
    return () => ro.disconnect()
  }, [])

  const room = width === 0 || width >= 2 * MIN_PANE
  const shown: EditorMode = readOnly ? 'preview' : mode === 'split' && !room ? 'write' : mode
  const small = width > 0 && width < 480

  useEffect(() => {
    if (typeof ref === 'function') ref(handle)
    else if (ref) ref.current = handle
  }, [handle, ref])

  useEffect(() => {
    const editor = handle?.scroller()
    if (shown !== 'split' || !handle || !editor || !pane.current) return
    return scrollTogether(editor, pane.current, {
      top: handle.topLine,
      to: handle.scrollToLine,
    })
  }, [handle, shown])

  return (
    <div ref={box} data-slot="document-editor" className="flex min-h-0 min-w-0 flex-1 flex-col">
      {banner}
      {!readOnly && (
        <div className="flex items-center justify-between gap-2 border-b px-2 py-1">
          <div
            role="toolbar"
            aria-label={t('components.documents.tools', 'Text tools')}
            className="flex min-w-0 items-center gap-0.5 overflow-x-auto"
          >
            {TOOLS.filter((c) => c.small || !small).map((c) => (
              <IconButton
                key={c.id}
                variant="ghost"
                label={t(`common.markdownEditor.${c.labelKey}`, c.label)}
                disabled={shown === 'preview'}
                onClick={() => handle?.command(c.id)}
              >
                <c.icon aria-hidden />
              </IconButton>
            ))}
            {!small && <span aria-hidden className="mx-1 h-5 w-px bg-border" />}
            <IconButton
              variant="ghost"
              label={t('components.documents.undo', 'Undo')}
              disabled={!can.undo || shown === 'preview'}
              onClick={() => handle?.undo()}
            >
              <Undo2 aria-hidden />
            </IconButton>
            {!small && (
              <IconButton
                variant="ghost"
                label={t('components.documents.redo', 'Redo')}
                disabled={!can.redo || shown === 'preview'}
                onClick={() => handle?.redo()}
              >
                <Redo2 aria-hidden />
              </IconButton>
            )}
          </div>
          <ViewSwitcher<EditorMode>
            value={shown}
            onChange={onMode}
            options={[
              { value: 'write', label: t('components.documents.write', 'Write') },
              ...(room
                ? [{ value: 'split' as const, label: t('components.documents.split', 'Split') }]
                : []),
              { value: 'preview', label: t('components.documents.preview', 'Preview') },
            ]}
          />
        </div>
      )}
      <div className={cn('grid min-h-0 flex-1', shown === 'split' && 'grid-cols-2')}>
        {/* Kept while Preview shows, so undo and the caret survive. */}
        {!readOnly && (
          <div
            hidden={shown === 'preview'}
            className={cn('flex min-h-0 min-w-0 flex-col', shown === 'split' && 'border-e')}
          >
            <CodeEditor
              key={docKey}
              ref={setHandle}
              initialText={initialText}
              onChange={(v) => {
                show(v)
                onChange(v)
              }}
              onHistory={(now) =>
                setCan((was) => (was.undo === now.undo && was.redo === now.redo ? was : now))
              }
              shortcuts={shortcuts}
              label={label}
              placeholder={placeholder}
              autoFocus={autoFocus}
              className={cn('min-h-0', !(whenEmpty && text === '') && 'flex-1')}
            />
            {whenEmpty && text === '' && (
              <div className="min-h-0 flex-1 overflow-auto p-4">{whenEmpty}</div>
            )}
          </div>
        )}
        {shown !== 'write' && (
          <div
            ref={pane}
            tabIndex={0}
            role="region"
            aria-label={t('components.documents.preview', 'Preview')}
            className="min-h-0 min-w-0 overflow-auto px-6 py-4 outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset max-md:px-4"
          >
            <TextPreview text={shownText} root={pane} />
          </div>
        )}
      </div>
    </div>
  )
}
