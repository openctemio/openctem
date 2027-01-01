'use client'

/**
 * The rendered text, part by part. Parts out of sight are not rendered until
 * they come near, and a part whose text did not change is not rendered again.
 * The content is sanitised and loads nothing from another site
 * (lib/sanitize-markdown.ts).
 */

import { memo, useEffect, useMemo, useRef, useState, type RefObject } from 'react'

import { MarkdownPreview } from '@/components/ui/markdown-editor'

import { previewChunks, type PreviewChunk } from './lib/preview-chunks'

const LINE_PX = 24

/** Only the space between the parts, that above a heading; the look is the shared preview's. */
const LOOK = 'grid gap-6 [&>*]:min-w-0'

/** Reads the Markdown again only when the text changed, not when it moved a line. */
const Body = memo(function Body({ content }: { content: string }) {
  return <MarkdownPreview content={content} file />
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
