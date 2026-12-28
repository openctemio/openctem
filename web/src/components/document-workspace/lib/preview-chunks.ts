/**
 * Cuts a Markdown text into parts that are rendered one by one. A letter typed
 * in a text of 5,000 lines then renders one part, not all of it, and the start
 * lines of the parts tie the preview's scrolling to the editor's.
 */

export interface PreviewChunk {
  /** 1-based line the part starts at. */
  line: number
  lines: number
  text: string
  /** Link addresses defined in other parts, needed to render this one. */
  refs: string
}

const LONG = 80
const FENCE = /^ {0,3}(`{3,}|~{3,})/
const REFERENCE = /^ {0,3}\[[^\]^]+\]:\s*\S+/

export function previewChunks(text: string): PreviewChunk[] {
  const lines = text.split('\n')
  const starts = [0]
  const refs: { at: number; text: string }[] = []
  let fence = ''
  lines.forEach((line, i) => {
    const mark = FENCE.exec(line)?.[1]
    if (mark) {
      if (!fence) fence = mark
      else if (mark[0] === fence[0] && mark.length >= fence.length) fence = ''
      return
    }
    if (fence) return
    if (REFERENCE.test(line)) refs.push({ at: i, text: line })
    if (i === 0) return
    // A paragraph that starts at an empty line's end, not an indented part of a list.
    const long = i - starts[starts.length - 1] >= LONG && lines[i - 1] === '' && /^\S/.test(line)
    if (/^ {0,3}#{1,6}\s/.test(line) || long) starts.push(i)
  })
  return starts.map((from, n) => {
    const to = starts[n + 1] ?? lines.length
    const part = lines.slice(from, to).join('\n')
    const needed = part.includes('][') || part.includes(']')
    return {
      line: from + 1,
      lines: to - from,
      text: part,
      refs: needed
        ? refs
            .filter((r) => r.at < from || r.at >= to)
            .map((r) => r.text)
            .join('\n')
        : '',
    }
  })
}
