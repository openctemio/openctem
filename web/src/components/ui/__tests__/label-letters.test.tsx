import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { ReactElement } from 'react'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { Bug } from 'lucide-react'
import { StatusLozenge } from '../status-lozenge'
import { Tag } from '../tag'
import { ToneChip } from '../tone-chip'

/** Classes that cut a text, and lines no higher than the font size. */
const CUTS =
  /(?:^|[\s:])(?:truncate|text-ellipsis|line-clamp-\S+|overflow-(?:y-)?(?:hidden|clip))(?=\s|$)/
const LOW_LINE = /(?:^|[\s:])leading-(?:none|3|\[1\])(?=\s|$)/
/** A size or a line of its own: the line height of the parent does not count. */
const OWN_LINE =
  /(?:^|\s)(?:leading-\S+|text-(?:xs|sm|base|lg|xl|\dxl|body|meta|cap|cap-m|dense|code|data|section|title|page))(?=\s|$)/
const OWN_ROOM = /(?:^|\s)py-(?:0\.5|[1-9]\S*)(?=\s|$)/

/**
 * A label that ends a long text in an ellipsis hides what is drawn outside its
 * own box. With a line only as high as the font size that box is lower than the
 * letters: the tail of "g" and the mark below "ạ" were cut, and a mark below a
 * letter changes the word in Vietnamese. So the cutting box needs either a line
 * higher than the font size or its own room above and below.
 */
function roomForLetters(root: HTMLElement): boolean {
  const box = root.querySelector('.truncate')
  if (!box) throw new Error('the label has no box that cuts its text')
  if (/(^|\s)py-(0\.5|1)(\s|$)/.test(box.className)) return true
  for (let el: Element | null = box; el && el !== root; el = el.parentElement) {
    const cls = el.getAttribute('class') ?? ''
    // An explicit line wins over the one a text role brings (theme.css).
    if (LOW_LINE.test(cls)) return false
    if (OWN_LINE.test(cls)) return true
  }
  throw new Error('the label names no line height')
}

const LABELS: [string, ReactElement][] = [
  ['tag', <Tag key="a" label="Lỗ hổng" icon={Bug} />],
  ['plain tag', <Tag key="b" label="Lỗ hổng" variant="plain" />],
  ['scoped tag', <Tag key="c" label="Lỗ hổng" scope="Nhóm" />],
  ['level tag', <Tag key="d" label="Nghiêm trọng" level={4} />],
  ['tone chip', <ToneChip key="e" tone="danger" label="Không đạt" />],
  ['status', <StatusLozenge key="f" tone="triage" label="Đang xử lý" />],
]

describe('labels show whole letters', () => {
  it.each(LABELS)('%s: the box that cuts a long text is not lower than its letters', (_, label) => {
    const { container } = render(label)
    expect(roomForLetters(container)).toBe(true)
  })
})

/** Every string in an expression: a class list behind cn() or a condition. */
function strings(node: ts.Node): string {
  let out = ''
  const visit = (n: ts.Node) => {
    if (ts.isStringLiteralLike(n) || ts.isTemplateHead(n) || ts.isTemplateMiddleOrTemplateTail(n))
      out += ` ${n.text}`
    ts.forEachChild(n, visit)
  }
  visit(node)
  return out
}

/** The elements that cut their text at a line no higher than the font size. */
function cutLetters(name: string, source: string): string[] {
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const found = new Set<string>()
  const report = (n: ts.Node) =>
    found.add(`${name}:${file.getLineAndCharacterOfPosition(n.getStart()).line + 1}`)
  const visit = (n: ts.Node, parentLow: boolean) => {
    let low = parentLow
    if (ts.isJsxElement(n) || ts.isJsxSelfClosingElement(n)) {
      const tag = ts.isJsxElement(n) ? n.openingElement : n
      const cls = tag.attributes.properties
        .filter((a) => ts.isJsxAttribute(a) && a.name.getText() === 'className')
        .map(strings)
        .join(' ')
      low = LOW_LINE.test(cls) || (parentLow && !OWN_LINE.test(cls))
      if (low && CUTS.test(cls) && !OWN_ROOM.test(cls)) report(tag)
    } else if (ts.isStringLiteralLike(n) && LOW_LINE.test(n.text) && CUTS.test(n.text)) {
      // A class list kept in a constant.
      if (!OWN_ROOM.test(n.text)) report(n)
    }
    ts.forEachChild(n, (child) => visit(child, low))
  }
  visit(file, false)
  return [...found]
}

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.name === '__tests__' || e.name === 'node_modules') return []
    const path = join(dir, e.name)
    if (e.isDirectory()) return sources(path)
    return /\.tsx?$/.test(e.name) ? [path] : []
  })
}

describe('no element cuts its text at a line as high as the font size', () => {
  it.each([
    ['on the element itself', '<b className="truncate leading-none">x</b>'],
    [
      'on its parent',
      '<i className="text-xs leading-none"><b className={cn("min-w-0 truncate")}>x</b></i>',
    ],
    ['in a constant', 'const LABEL = "line-clamp-1 leading-none"'],
  ])('refuses the pair %s', (_, source) => {
    expect(cutLetters('a.tsx', source)).toEqual(['a.tsx:1'])
  })

  it.each([
    ['a higher line', '<b className="truncate leading-4">x</b>'],
    ['room of its own', '<i className="leading-none"><b className="truncate py-0.5">x</b></i>'],
    ['a line of its own', '<i className="leading-none"><b className="truncate text-xs">x</b></i>'],
  ])('allows %s', (_, source) => {
    expect(cutLetters('a.tsx', source)).toEqual([])
  })

  it('holds in the app and in the console', () => {
    const files = [...sources('src'), ...sources('console/src')]
    expect(files.length).toBeGreaterThan(1000)
    const found = files.flatMap((path) => {
      const source = readFileSync(path, 'utf8')
      return LOW_LINE.test(source) ? cutLetters(path, source) : []
    })
    expect(found).toEqual([])
  })
})
