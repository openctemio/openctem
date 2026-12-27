import type { AssistantCitation, AssistantMessage } from '../types'

const MARK = /\[\[([a-z_]{1,20}):([^[\]\s]{1,200})\]\]/g

/** In-page target of the n-th citation; the only link an answer may hold. */
export const citeTarget = (n: number) => `#cite-${n}`

/** The citation a link target names, or undefined for any other target. */
export function citationOf(
  href: string | undefined,
  citations: readonly AssistantCitation[]
): number | undefined {
  const m = /^#cite-(\d{1,3})$/.exec(href ?? '')
  const n = m ? Number(m[1]) : NaN
  return n >= 1 && n <= citations.length ? n : undefined
}

/**
 * Turns the API's `[[type:id]]` marks into numbered links to the citations
 * under the answer. A mark without a citation is dropped.
 */
export function withCitationLinks(
  content: string,
  citations: readonly AssistantCitation[]
): string {
  // A mark is a link, never an image.
  return content.replace(/!+(?=\[\[)/g, '').replace(MARK, (_, type: string, id: string) => {
    const i = citations.findIndex((c) => c.type === type && c.id === id)
    return i < 0 ? '' : `[${i + 1}](${citeTarget(i + 1)})`
  })
}

/** The citations the text itself links. */
export function linkedCitations(
  content: string,
  citations: readonly AssistantCitation[]
): Set<AssistantCitation> {
  const out = new Set<AssistantCitation>()
  for (const [, type, id] of content.matchAll(MARK)) {
    const c = citations.find((x) => x.type === type && x.id === id)
    if (c) out.add(c)
  }
  return out
}

/** An answer as plain text to paste elsewhere, with the addresses of its records. */
export function answerAsText(message: AssistantMessage, origin: string): string {
  const { citations } = message
  const url = (c: AssistantCitation) => (c.href.startsWith('/') ? origin + c.href : c.href)
  const text = message.content
    .replace(MARK, (_, type: string, id: string) => {
      const i = citations.findIndex((c) => c.type === type && c.id === id)
      return i < 0 ? '' : `[${i + 1}]`
    })
    .replace(/\*\*(.+?)\*\*/g, '$1')
  const lines = citations.map((c, i) => {
    const facts = [c.label || c.id, c.severity, c.asset].filter(Boolean).join(', ')
    return `[${i + 1}] ${facts}${c.why ? `: ${c.why}` : ''}\n    ${url(c)}`
  })
  return [text.trim(), lines.join('\n')].filter(Boolean).join('\n\n')
}
