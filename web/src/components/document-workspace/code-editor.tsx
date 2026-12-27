'use client'

/**
 * The writing field: CodeMirror 6 with line numbers and Markdown colours.
 *
 * Load it only with `loadPart(() => import(...))`: the library is a tenth of a
 * megabyte that no other page needs. It has no language package: the colours
 * are a few patterns painted on the visible lines, so a text of 5,000 lines
 * types as fast as a short one. Tab is not bound, so it leaves the field as in
 * any other.
 */

import { useEffect, useImperativeHandle, useRef, type Ref } from 'react'
import {
  defaultKeymap,
  history,
  historyKeymap,
  redo,
  redoDepth,
  undo,
  undoDepth,
} from '@codemirror/commands'
import { Compartment, EditorState, RangeSetBuilder, type Extension } from '@codemirror/state'
import {
  Decoration,
  EditorView,
  ViewPlugin,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  placeholder as placeholderText,
  type DecorationSet,
  type ViewUpdate,
} from '@codemirror/view'

import { applyMarkdownCommand, type MarkdownCommandId } from '@/lib/markdown-commands'
import { statusToneVars } from '@/lib/status-colors'

export interface CodeEditorHandle {
  command: (id: MarkdownCommandId) => void
  undo: () => void
  redo: () => void
  focus: () => void
  /** Puts the caret on a line (1-based) and shows it. */
  goToLine: (line: number) => void
  select: (from: number, to: number) => void
  /** Replaces the whole text; undo brings the old one back. */
  replaceAll: (text: string) => void
  text: () => string
  /** The element that scrolls. */
  scroller: () => HTMLElement | null
  /** The line at the top, with a fraction, and scrolling to one. */
  topLine: () => number
  scrollToLine: (line: number) => void
}

export interface CodeEditorProps {
  /** The text at mount. Later changes come from `onChange` or `replaceAll`. */
  initialText: string
  onChange: (text: string) => void
  onHistory?: (can: { undo: boolean; redo: boolean }) => void
  /** Keys such as "Mod-f"; return after handling, the browser does nothing more. */
  shortcuts?: Record<string, () => void>
  label: string
  placeholder?: string
  readOnly?: boolean
  autoFocus?: boolean
  className?: string
  ref?: Ref<CodeEditorHandle>
}

const heading = Decoration.line({ class: 'cm-md-heading' })
const code = Decoration.mark({ class: 'cm-md-code' })
const strong = Decoration.mark({ class: 'cm-md-strong' })
const mark = Decoration.mark({ class: 'cm-md-mark' })
const INLINE = /(`[^`]+`)|(\*\*[^*]+\*\*)|^\s*(?:[-*+]|\d+\.|>) |\|/g

function paint(view: EditorView): DecorationSet {
  const out = new RangeSetBuilder<Decoration>()
  for (const { from, to } of view.visibleRanges) {
    for (let pos = from; pos <= to;) {
      const line = view.state.doc.lineAt(pos)
      if (/^ {0,3}#{1,6} /.test(line.text)) out.add(line.from, line.from, heading)
      else if (line.length < 2000)
        for (const m of line.text.matchAll(INLINE))
          out.add(
            line.from + m.index,
            line.from + m.index + m[0].length,
            m[1] ? code : m[2] ? strong : mark
          )
      pos = line.to + 1
    }
  }
  return out.finish()
}

const colours = ViewPlugin.fromClass(
  class {
    decorations: DecorationSet
    constructor(view: EditorView) {
      this.decorations = paint(view)
    }
    update(u: ViewUpdate) {
      if (u.docChanged || u.viewportChanged) this.decorations = paint(u.view)
    }
  },
  { decorations: (p) => p.decorations }
)

const amber = statusToneVars('accepted')

const look = EditorView.theme({
  '&': { height: '100%', backgroundColor: 'transparent', color: 'var(--foreground)' },
  '&.cm-focused': { outline: 'none' },
  '.cm-scroller': {
    overflow: 'auto',
    fontFamily: 'var(--font-mono)',
    fontSize: '0.8125rem',
    lineHeight: '1.375rem',
  },
  '.cm-content': { paddingBlock: '0.75rem', caretColor: 'var(--foreground)' },
  '.cm-line': { paddingInline: '0.75rem 1rem' },
  '.cm-gutters': {
    backgroundColor: 'transparent',
    color: 'var(--muted-foreground)',
    border: 'none',
  },
  '.cm-lineNumbers .cm-gutterElement': { minWidth: '2.5rem', paddingInline: '0.5rem 0.25rem' },
  '.cm-activeLine, .cm-activeLineGutter': { backgroundColor: 'var(--muted)' },
  '.cm-cursor': { borderLeftColor: 'var(--foreground)' },
  '.cm-placeholder': { color: 'var(--muted-foreground)' },
  '.cm-md-heading': { color: 'var(--signal-text)', fontWeight: '700' },
  '.cm-md-strong': { fontWeight: '700' },
  '.cm-md-code': { color: amber.fg },
  '.cm-md-mark': { color: amber.fg },
})

/** Letters measured before a late font arrives would misplace the caret. */
function measureWhenFontsLoad(view: EditorView): () => void {
  const fonts = document.fonts
  if (!fonts?.addEventListener) return () => {}
  const measure = () => view.requestMeasure()
  void fonts.ready.then(measure)
  fonts.addEventListener('loadingdone', measure)
  return () => fonts.removeEventListener('loadingdone', measure)
}

export default function CodeEditor({
  initialText,
  onChange,
  onHistory,
  shortcuts,
  label,
  placeholder,
  readOnly = false,
  autoFocus = false,
  className,
  ref,
}: CodeEditorProps) {
  const host = useRef<HTMLDivElement>(null)
  const view = useRef<EditorView | null>(null)
  const live = useRef({ onChange, onHistory, shortcuts })
  const access = useRef(new Compartment())
  const first = useRef({ initialText, readOnly, autoFocus, label, placeholder })

  useEffect(() => {
    live.current = { onChange, onHistory, shortcuts }
  })

  useEffect(() => {
    if (!host.current) return
    const { initialText: doc, readOnly: ro, autoFocus: focus, ...text } = first.current
    const extensions: Extension[] = [
      lineNumbers(),
      history(),
      EditorView.lineWrapping,
      highlightActiveLine(),
      highlightActiveLineGutter(),
      colours,
      look,
      access.current.of([EditorState.readOnly.of(ro), EditorView.editable.of(!ro)]),
      EditorView.contentAttributes.of({ 'aria-label': text.label, spellcheck: 'true' }),
      keymap.of([
        ...Object.keys(live.current.shortcuts ?? {}).map((key) => ({
          key,
          run: () => {
            live.current.shortcuts?.[key]?.()
            return true
          },
        })),
        ...defaultKeymap,
        ...historyKeymap,
      ]),
      EditorView.updateListener.of((u) => {
        if (!u.docChanged) return
        live.current.onChange(u.state.doc.toString())
        live.current.onHistory?.({ undo: undoDepth(u.state) > 0, redo: redoDepth(u.state) > 0 })
      }),
      ...(text.placeholder ? [placeholderText(text.placeholder)] : []),
    ]
    const v = new EditorView({
      parent: host.current,
      // Line ends are stored as \n, as the server keeps them.
      state: EditorState.create({ doc, extensions }),
    })
    view.current = v
    if (focus) v.focus()
    const release = measureWhenFontsLoad(v)
    return () => {
      release()
      v.destroy()
      view.current = null
    }
  }, [])

  useEffect(() => {
    view.current?.dispatch({
      effects: access.current.reconfigure([
        EditorState.readOnly.of(readOnly),
        EditorView.editable.of(!readOnly),
      ]),
    })
  }, [readOnly])

  useImperativeHandle(
    ref,
    (): CodeEditorHandle => ({
      command(id) {
        const v = view.current
        if (!v || v.state.readOnly) return
        const { from, to } = v.state.selection.main
        const edit = applyMarkdownCommand(id, {
          value: v.state.doc.toString(),
          start: from,
          end: to,
        })
        v.dispatch({
          changes: { from: edit.from, to: edit.to, insert: edit.text },
          selection: { anchor: edit.selStart, head: edit.selEnd },
          scrollIntoView: true,
          userEvent: 'input',
        })
        v.focus()
      },
      undo: () => void (view.current && undo(view.current)),
      redo: () => void (view.current && redo(view.current)),
      focus: () => view.current?.focus(),
      goToLine(line) {
        const v = view.current
        if (!v) return
        const at = v.state.doc.line(Math.min(Math.max(1, line), v.state.doc.lines)).from
        v.dispatch({
          selection: { anchor: at },
          effects: EditorView.scrollIntoView(at, { y: 'start', yMargin: 12 }),
        })
        v.focus()
      },
      select(from, to) {
        view.current?.dispatch({
          selection: { anchor: from, head: to },
          effects: EditorView.scrollIntoView(from, { y: 'center' }),
        })
      },
      replaceAll(text) {
        const v = view.current
        v?.dispatch({
          changes: { from: 0, to: v.state.doc.length, insert: text },
          selection: { anchor: 0 },
          userEvent: 'input',
        })
      },
      text: () => view.current?.state.doc.toString() ?? '',
      scroller: () => view.current?.scrollDOM ?? null,
      topLine() {
        const v = view.current
        if (!v) return 1
        const block = v.lineBlockAtHeight(v.scrollDOM.scrollTop)
        const part = (v.scrollDOM.scrollTop - block.top) / Math.max(1, block.height)
        return v.state.doc.lineAt(block.from).number + Math.min(1, Math.max(0, part))
      },
      scrollToLine(line) {
        const v = view.current
        if (!v) return
        const n = Math.min(Math.max(1, Math.floor(line)), v.state.doc.lines)
        const block = v.lineBlockAt(v.state.doc.line(n).from)
        v.scrollDOM.scrollTop = block.top + (line - n) * block.height
      },
    }),
    []
  )

  return <div ref={host} className={className} data-slot="code-editor" />
}
