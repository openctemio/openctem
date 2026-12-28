import { describe, expect, it } from 'vitest'
import './blob-array-buffer'
import { readTextFile, type TextFileRules } from '../read-text-files'

const rules: TextFileRules = {
  extensions: ['.md', '.txt'],
  maxBytes: 20,
  refuse: (name) => (name.toLowerCase() === 'skill.md' ? 'instructions' : null),
}
const file = (name: string, body: BlobPart) => new File([body], name)

// Scenario 18.
describe('readTextFile', () => {
  it('reads UTF-8 text without its byte order mark, exactly', async () => {
    const body = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode('Tên\r\n')])
    await expect(readTextFile(file('a.md', body), rules)).resolves.toEqual({
      ok: true,
      name: 'a.md',
      text: 'Tên\r\n',
    })
  })

  it.each([
    ['too large', file('b.md', 'x'.repeat(21)), 'large'],
    ['not UTF-8', file('c.txt', new Uint8Array([0x54, 0xea, 0x6e])), 'notText'],
    ['a binary file named .txt', file('c.txt', new Uint8Array([0x41, 0, 0x42])), 'notText'],
    ['another kind', file('d.docx', 'x'), 'kind'],
    ['a kind the caller refuses', file('SKILL.md', 'x'), 'instructions'],
    ['an empty file', file('e.md', ''), 'empty'],
  ])('refuses %s', async (_n, f, reason) => {
    await expect(readTextFile(f, rules)).resolves.toEqual({ ok: false, name: f.name, reason })
  })
})
