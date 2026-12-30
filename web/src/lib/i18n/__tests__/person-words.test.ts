import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

// One word per person: the one a finding is assigned to is the assignee, the
// built-in roles are remediator and remediation lead. Keys and API values
// (fixer, fix_lead) stay; only what people read is checked.
const OLD: Record<string, RegExp> = {
  en: /\bfixers?\b|\bfix leads?\b/i,
  vi: /người sửa|trưởng nhóm sửa/i,
}

const DIR = join(process.cwd(), 'src/lib/i18n/dictionaries')

describe('words for people', () => {
  it.each(Object.keys(OLD))('no text says the old word (%s)', (lang) => {
    const found = readdirSync(join(DIR, lang))
      .filter((f) => f.endsWith('.json'))
      .flatMap((f) =>
        Object.entries(
          JSON.parse(readFileSync(join(DIR, lang, f), 'utf8')) as Record<string, unknown>
        )
      )
      .filter(([, v]) => typeof v === 'string' && OLD[lang].test(v))
      .map(([k]) => k)
    expect(found).toEqual([])
  })
})
