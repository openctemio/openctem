import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

/** One Vietnamese word for one thing, everywhere the reader meets it. */
const BANNED: [RegExp, string][] = [
  [/báo sai|báo động giả/i, 'dương tính giả'],
  [/(hai|2) yếu tố/i, 'hai lớp'],
]

const VI = [join(__dirname, '../dictionaries/vi')]
const files = VI.flatMap((dir) => readdirSync(dir).map((f) => join(dir, f))).concat(
  join(__dirname, '../../../../../server/pkg/notifymsg/locales/vi.json')
)

const strings = (v: unknown): string[] =>
  typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v).flatMap(strings) : []

describe('Vietnamese word choice', () => {
  it.each(BANNED)('never writes %s (write "%s")', (banned) => {
    const hits = files.flatMap((f) =>
      strings(JSON.parse(readFileSync(f, 'utf8')))
        .filter((s) => banned.test(s))
        .map((s) => `${f.split('/').pop()}: ${s}`)
    )
    expect(hits).toEqual([])
  })
})
