import { describe, expect, it } from 'vitest'
import { previewChunks } from '../preview-chunks'

describe('previewChunks', () => {
  it('cuts at headings, never inside code, and keeps every line', () => {
    const text = '# A\ntext\n```\n# no\n\n```\n## B\nmore\n'
    const chunks = previewChunks(text)
    expect(chunks.map((c) => [c.line, c.text])).toEqual([
      [1, '# A\ntext\n```\n# no\n\n```'],
      [7, '## B\nmore\n'],
    ])
  })

  it('cuts a long stretch without headings at an empty line', () => {
    const text = Array.from({ length: 300 }, (_, i) => (i % 3 ? `line ${i}` : '')).join('\n')
    const chunks = previewChunks(text)
    expect(chunks.length).toBeGreaterThan(2)
    expect(chunks.map((c) => c.text).join('\n')).toBe(text)
  })

  it('gives link addresses defined elsewhere to the chunks that name them', () => {
    const [first] = previewChunks('# A\nsee [docs][d]\n# B\n[d]: https://example.com/d')
    expect(first.refs).toBe('[d]: https://example.com/d')
  })
})
