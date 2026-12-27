import { describe, expect, it } from 'vitest'
import { fileNameFrom, outline } from '../outline'

describe('outline', () => {
  it('lists headings with their line and level, not those in code', () => {
    const text =
      '# One\n\n```\n# not a heading\n```\n## Two ##\n~~~\n## no\n~~~\n#no space\n### Three'
    expect(outline(text)).toEqual([
      { line: 1, level: 1, text: 'One' },
      { line: 6, level: 2, text: 'Two' },
      { line: 11, level: 3, text: 'Three' },
    ])
  })

  it('names a file after its first heading', () => {
    expect(fileNameFrom('# Phân loại lỗi ở hệ thống Đà Nẵng\n', 'untitled')).toBe(
      'phan-loai-loi-o-he-thong-da-nang.md'
    )
    expect(fileNameFrom('no heading', 'untitled')).toBe('untitled.md')
    expect(fileNameFrom('# ///', 'untitled')).toBe('untitled.md')
    expect(fileNameFrom(`# ${'long '.repeat(80)}`, 'x').length).toBeLessThanOrEqual(80)
  })
})
