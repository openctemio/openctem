/**
 * Two guards that keep one wording per pattern.
 *
 * 1. A count before a plural verb ("{count} are out of scope") says "1 are".
 *    Such strings carry an ICU plural block so one reads "1 is out of scope".
 *    Vietnamese has no plural forms, so only English is checked.
 * 2. The step-up (second step) code field has one label everywhere: the same
 *    box was called "Authentication code" in three places and "Authenticator
 *    code" in a fourth.
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

const DICT = join(process.cwd(), 'src', 'lib', 'i18n', 'dictionaries')

function load(lang: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const f of readdirSync(join(DICT, lang)).filter((n) => n.endsWith('.json'))) {
    Object.assign(out, JSON.parse(readFileSync(join(DICT, lang, f), 'utf8')))
  }
  return out
}

const PLURAL_BLOCK = /\{\w+,\s*plural,(?:\s*(?:=\d+|\w+)\s*\{(?:[^{}]|\{[^{}]*\})*\})+\s*\}/g
const COUNT_PLURAL_VERB =
  /\{count\} (?:are|were|do not|do|have|wait|resolve|need|match|belong|appear)\b/

describe('count and verb agreement', () => {
  it('has no English "{count} are ..." without a plural block', () => {
    const bad = Object.entries(load('en'))
      // A key that is itself one plural form ("...other") is already split by count.
      .filter(([k]) => !/\.(one|other)$/.test(k))
      .filter(([, v]) => COUNT_PLURAL_VERB.test(v.replace(PLURAL_BLOCK, '')))
      .map(([k]) => k)
    expect(bad).toEqual([])
  })

  it('catches a bare plural verb and spares a plural block', () => {
    expect(COUNT_PLURAL_VERB.test('{count} are out of scope')).toBe(true)
    expect(
      COUNT_PLURAL_VERB.test(
        '{count, plural, one {# is out of scope} other {# are out of scope}}'.replace(
          PLURAL_BLOCK,
          ''
        )
      )
    ).toBe(false)
  })
})

describe('one label for the step-up code field', () => {
  const KEYS = [
    'auth.mfa.codeLabel',
    'settings.twoFactor.codeLabel',
    'scanWindows.override.codeLabel',
    'sensors.pair.authCode',
  ]
  for (const lang of ['en', 'vi']) {
    it(`reads the same in ${lang}`, () => {
      const d = load(lang)
      const labels = new Set(KEYS.map((k) => d[k]))
      expect([...labels]).toHaveLength(1)
    })
  }
})
