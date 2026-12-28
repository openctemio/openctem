'use client'

/**
 * The rendered text, part by part. Parts out of sight are not rendered until
 * they come near, and a part whose text did not change is not rendered again.
 * The content is sanitised and loads nothing from another site
 * (lib/sanitize-markdown.ts).
 */

import { memo, useEffect, useMemo, useRef, useState, type RefObject } from 'react'

import { MarkdownPreview } from '@/components/ui/markdown-editor'
import { cn } from '@/lib/utils'

import { previewChunks, type PreviewChunk } from './lib/preview-chunks'

const LINE_PX = 24

/**
 * The sizes and spacing of a whole document. Colours, fonts and list marks
 * come from the shared preview. The renderer's stylesheet is not in a layer,
 * so only `!` gets past it.
 */
const LOOK = cn(
  'grid gap-4 [&>*]:min-w-0',
  '[&_.wmde-markdown]:text-body! [&_.wmde-markdown]:leading-relaxed!',
  '[&_.wmde-markdown_:is(h1,h2,h3,h4,h5,h6)]:mb-2! [&_.wmde-markdown_:is(h1,h2,h3,h4,h5,h6)]:font-semibold!',
  '[&_.wmde-markdown_h1]:text-dialog! [&_.wmde-markdown_h2]:text-section! [&_.wmde-markdown_:is(h3,h4,h5,h6)]:text-body!',
  '[&_.wmde-markdown_:is(p,ul,ol,table,pre,blockquote)]:mb-3!',
  '[&_.wmde-markdown_:is(ul,ol)]:ps-6!'
)

/** Reads the Markdown again only when the text changed, not when it moved a line. */
const Body = memo(function Body({ content }: { content: string }) {
  return <MarkdownPreview content={content} />
})

const Part = memo(function Part({
  text,
  refs,
  line,
  lines,
  root,
}: PreviewChunk & { root: RefObject<HTMLElement | null> }) {
  const box = useRef<HTMLDivElement>(null)
  const [near, setNear] = useState(typeof IntersectionObserver === 'undefined')
  useEffect(() => {
    const el = box.current
    if (near || !el) return
    const seen = new IntersectionObserver((e) => e.some((x) => x.isIntersecting) && setNear(true), {
      root: root.current,
      rootMargin: '800px 0px',
    })
    seen.observe(el)
    return () => seen.disconnect()
  }, [near, root])
  return (
    <div
      ref={box}
      data-line={line}
      data-lines={lines}
      style={near ? undefined : { minHeight: lines * LINE_PX }}
    >
      {near && <Body content={refs ? `${text}\n\n${refs}` : text} />}
    </div>
  )
})

export function TextPreview({
  text,
  root,
}: {
  text: string
  /** The element that scrolls. */
  root: RefObject<HTMLElement | null>
}) {
  const chunks = useMemo(() => previewChunks(text), [text])
  return (
    <div className={LOOK}>
      {chunks.map((c, i) => (
        <Part key={i} {...c} root={root} />
      ))}
    </div>
  )
}
