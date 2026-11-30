import { describe, expect, it } from 'vitest'
import {
  collapsedWindow,
  findingCodeView,
  groupStepBlocks,
  lineSegments,
  markRange,
  type BlockStep,
} from './code-context'

describe('markRange', () => {
  it('uses the 1-based column range, end exclusive', () => {
    expect(
      markRange('const id = req.query.id', { line: 1, startCol: 12, endCol: 24, kind: 'source' })
    ).toEqual({ start: 11, end: 23 })
  })
  it('searches the token when there are no columns', () => {
    expect(markRange('db.query(sql)', { line: 1, token: 'sql', kind: 'sink' })).toEqual({
      start: 9,
      end: 12,
    })
  })
  it('marks nothing when the token is not in the line', () => {
    expect(markRange('abc', { line: 1, token: 'zzz', kind: 'sink' })).toBeNull()
    expect(lineSegments('abc', [{ line: 1, token: 'zzz', kind: 'sink' }])).toEqual([
      { text: 'abc', marked: false },
    ])
  })
})

describe('collapsedWindow', () => {
  it('keeps flagged lines plus two either side', () => {
    expect(collapsedWindow(1, 20, [{ from: 10, to: 10 }], [])).toEqual({ from: 8, to: 12 })
  })
  it('returns null when everything already shows', () => {
    expect(collapsedWindow(1, 5, [{ from: 3, to: 3 }], [])).toBeNull()
  })
})

describe('findingCodeView', () => {
  it('prefers the context and flags start..end', () => {
    const v = findingCodeView({
      contextSnippet: 'a\nb\nc',
      contextStartLine: 9,
      startLine: 10,
      endLine: 11,
      snippet: 'b',
    })
    expect(v).toMatchObject({ startLine: 9, flagged: [{ from: 10, to: 11 }] })
  })
  it('falls back to the snippet at its own line', () => {
    const v = findingCodeView({ snippet: 'x\ny', startLine: 4 })
    expect(v).toMatchObject({ startLine: 4, flagged: [{ from: 4, to: 5 }] })
  })
  it('is null without code', () => {
    expect(findingCodeView({ startLine: 3 })).toBeNull()
  })
})

const step = (path: string, line: number, start: number, n = 11): BlockStep => ({
  window: { path, startLine: start, lines: Array.from({ length: n }, (_, i) => 'L' + (start + i)) },
  flagged: { from: line, to: line },
  mark: { line, kind: 'source', label: String(line) },
})

describe('groupStepBlocks', () => {
  it('merges overlapping windows of one file into the union', () => {
    const { blocks, blockOf } = groupStepBlocks([
      step('a.js', 19, 14),
      step('a.js', 20, 15),
      step('a.js', 22, 17),
    ])
    expect(blocks).toHaveLength(1)
    expect(blockOf).toEqual([0, 0, 0])
    expect(blocks[0].startLine).toBe(14)
    expect(blocks[0].code.split('\n')).toHaveLength(14)
  })
  it('merges windows that only touch', () => {
    const { blocks } = groupStepBlocks([step('a.js', 5, 1, 5), step('a.js', 8, 6, 5)])
    expect(blocks).toHaveLength(1)
  })
  it('keeps other files and far steps in separate blocks, in order', () => {
    const { blocks } = groupStepBlocks([
      step('a.js', 19, 14),
      step('b.js', 20, 15),
      step('a.js', 90, 85),
    ])
    expect(blocks.map((b) => b.path)).toEqual(['a.js', 'b.js', 'a.js'])
  })
  it('gives a step without a window no block and does not merge across it', () => {
    const none: BlockStep = { flagged: { from: 1, to: 1 }, mark: { line: 1, kind: 'sink' } }
    const { blocks, blockOf } = groupStepBlocks([step('a.js', 19, 14), none, step('a.js', 20, 15)])
    expect(blockOf).toEqual([0, null, 1])
    expect(blocks).toHaveLength(2)
  })
})
