/** Headings of a Markdown text, and the file name its first heading gives. */

export interface OutlineHeading {
  /** 1-based line number. */
  line: number
  level: number
  text: string
}

const HEADING = /^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$/
const FENCE = /^ {0,3}(`{3,}|~{3,})/

export function outline(text: string): OutlineHeading[] {
  const out: OutlineHeading[] = []
  let fence = ''
  text.split('\n').forEach((raw, i) => {
    const mark = FENCE.exec(raw)?.[1]
    if (mark) {
      if (!fence) fence = mark
      else if (mark[0] === fence[0] && mark.length >= fence.length) fence = ''
      return
    }
    if (fence) return
    const m = HEADING.exec(raw)
    if (m?.[2]) out.push({ line: i + 1, level: m[1].length, text: m[2] })
  })
  return out
}

const MAX_NAME = 80

/** "# Phân loại lỗi" gives "phan-loai-loi.md"; `fallback` when there is no heading. */
export function fileNameFrom(text: string, fallback: string): string {
  const slug = (outline(text)[0]?.text ?? '')
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/[đĐ]/g, 'd')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-')
    .slice(0, MAX_NAME - 3)
    .replace(/^-+|-+$/g, '')
  return `${slug || fallback}.md`
}
