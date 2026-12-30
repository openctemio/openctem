/**
 * A person who leaves the organization is removed from it. "Offboard" is HR
 * jargon, and the Vietnamese words for it said that the person is fired. The
 * action, its state and every sentence that points to it use one pair of
 * words; keys, codes and API names keep theirs.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const DICT = join(__dirname, '..', 'dictionaries')

function saying(lang: string, words: RegExp): string[] {
  return readdirSync(join(DICT, lang)).flatMap((file) => {
    const dict = JSON.parse(readFileSync(join(DICT, lang, file), 'utf8')) as Record<string, string>
    return Object.entries(dict)
      .filter(([, text]) => words.test(text))
      .map(([key]) => key)
  })
}

describe('the words for a person who leaves', () => {
  it('English never says offboard', () => {
    expect(saying('en', /offboard/i)).toEqual([])
  })

  it('Vietnamese never says that the person is fired, nor the English word', () => {
    expect(saying('vi', /thôi việc|cho thành viên nghỉ|offboard/i)).toEqual([])
  })
})
