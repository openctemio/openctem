/**
 * Guard: an English string that puts a count before a plural noun ("{count}
 * assets") says "1 assets" for one item. Such strings carry an ICU plural
 * block instead: "{count, plural, one {# asset} other {# assets}}".
 * Vietnamese has no plural forms, so only the English catalog is checked.
 */
import { describe, it, expect } from 'vitest'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { translate, registerDictionary } from '@/lib/i18n'

const EN_DIR = join(process.cwd(), 'src', 'lib', 'i18n', 'dictionaries', 'en')

/** Count variables, then an optional adjective, then a word ending in s ("assets", "CVEs"). */
const COUNT_BEFORE_NOUN = new RegExp(
  '\\{(count|n|total|days|hours|minutes|seconds|weeks|months|added|removed|max|min|selected|remaining|done|failed|skipped|created|updated|deleted|matched|cap|limit|required|evaluated|closed|used|cols|received|requested|[a-z][a-zA-Z]*(?:Count|Total|Created|Updated)|(?!(?:status|alias|address|class|process|access|this|its|is|has|was|does|as)\\b)[a-z]+s)\\} ' +
    '(?:(?:new|open|more|other|unique|active|failed|closed|resolved|selected|matching|affected|related|known|existing|skipped|blocked|recent|duplicate) )?([a-z]+s|[A-Z][A-Z0-9]+s)\\b',
  'g'
)
/** Words ending in s that are not plural nouns. */
const NOT_NOUN = new Set([
  'is',
  'this',
  'as',
  'does',
  'pass',
  'status',
  'stays',
  'uses',
  'creates',
  'was',
  'has',
  'its',
  'always',
  'waits',
  'breaks',
  'ms',
  'goes',
  'needs',
  'serious',
  'gets',
])
const PLURAL_BLOCK = /\{\w+,\s*plural,(?:\s*(?:=\d+|\w+)\s*\{[^{}]*\})+\s*\}/g

function withoutPluralBlocks(s: string): string {
  return s.replace(PLURAL_BLOCK, '')
}

describe('plural strings', () => {
  it('has no English count before a plural noun without a plural block', () => {
    const bad: string[] = []
    for (const file of readdirSync(EN_DIR).filter((f) => f.endsWith('.json'))) {
      const dict = JSON.parse(readFileSync(join(EN_DIR, file), 'utf8')) as Record<string, string>
      for (const [key, value] of Object.entries(dict)) {
        for (const m of withoutPluralBlocks(value).matchAll(COUNT_BEFORE_NOUN)) {
          if (!NOT_NOUN.has(m[2])) bad.push(`${key}: ${value}`)
        }
      }
    }
    expect(bad).toEqual([])
  })

  it('never puts a count before a noun given as a placeholder ("{count} more {label}")', () => {
    // The noun arrives already in one form, so "1 more retest results" cannot
    // be avoided: such strings name the noun first ("{label}: {count} more").
    const countBeforePlaceholderNoun = /\{(count|n|total)\} more \{\w+\}/
    const bad: string[] = []
    for (const file of readdirSync(EN_DIR).filter((f) => f.endsWith('.json'))) {
      const dict = JSON.parse(readFileSync(join(EN_DIR, file), 'utf8')) as Record<string, string>
      for (const [key, value] of Object.entries(dict)) {
        if (countBeforePlaceholderNoun.test(value)) bad.push(`${key}: ${value}`)
      }
    }
    expect(bad).toEqual([])
  })

  it('keeps the verb with its counted subject (1 target has, 2 targets have)', () => {
    // A plural block that starts a clause and is followed by a plural verb reads
    // "1 target have" for one: the verb belongs inside the branches.
    const verbAfterBlock =
      /(?:^|: |; |, |\. |until )\{\w+, plural, one \{[^{}]*\} other \{[^{}]*\}\} (are|have|were|do|block|exceed|match|need|use|wait|run|stay|belong)\b/
    const bad: string[] = []
    for (const file of readdirSync(EN_DIR).filter((f) => f.endsWith('.json'))) {
      const dict = JSON.parse(readFileSync(join(EN_DIR, file), 'utf8')) as Record<string, string>
      for (const [key, value] of Object.entries(dict)) {
        if (verbAfterBlock.test(value)) bad.push(`${key}: ${value}`)
      }
    }
    expect(bad).toEqual([])
  })

  it('never fills a count by string replacement after t() (it would skip the plural)', () => {
    const src = join(process.cwd(), 'src')
    const offenders: string[] = []
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const name = entry.name
        const full = join(dir, name)
        if (entry.isDirectory()) {
          if (name !== '__tests__' && name !== 'node_modules') walk(full)
        } else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) {
          if (/\.replace\(\s*['"]\{(count|n|total)\}['"]/.test(readFileSync(full, 'utf8')))
            offenders.push(full.slice(src.length + 1))
        }
      }
    }
    walk(src)
    expect(offenders).toEqual([])
  })

  it('picks the branch and writes the number in the reader locale', () => {
    const en = { k: '{count, plural, one {# asset} other {# assets}} selected' }
    const vi = { k: '{count, plural, other {# tài sản}} đã chọn' }
    registerDictionary('en', en)
    registerDictionary('vi', vi)
    expect(translate(en, 'k', undefined, { count: 1 })).toBe('1 asset selected')
    expect(translate(en, 'k', undefined, { count: 12840 })).toBe('12,840 assets selected')
    expect(translate(vi, 'k', undefined, { count: 12840 })).toBe('12.840 tài sản đã chọn')
    expect(translate(en, 'k', undefined, { count: 12840 }, 'vi')).toBe('12.840 assets selected')
  })

  it('groups a count in a language without plural blocks', () => {
    registerDictionary('en', { c: '{count, plural, one {# open finding} other {# open findings}}' })
    const vi = { c: '{count} phát hiện đang mở', p: 'Cổng {port}' }
    registerDictionary('vi', vi)
    expect(translate(vi, 'c', undefined, { count: 12840 })).toBe('12.840 phát hiện đang mở')
    // A number that is not a count in English stays as written.
    expect(translate(vi, 'p', undefined, { port: 12840 })).toBe('Cổng 12840')
  })

  it('groups a count on a page without the English catalog, whatever the fallback says', () => {
    // One catalog per page: a Vietnamese page has no English string to read the
    // plural block from, and a call's fallback may be the old "{count} ..." form.
    const vi = { many: '{count} phát hiện đang mở', year: 'Năm {year}' }
    registerDictionary('vi', vi)
    expect(translate(vi, 'many', '{count} open findings', { count: 12840 }, 'vi')).toBe(
      '12.840 phát hiện đang mở'
    )
    expect(translate(vi, 'year', 'Year {year}', { year: 2026 }, 'vi')).toBe('Năm 2026')
  })

  it('groups every other whole-number quantity, so no raw count reaches a sentence', () => {
    // "{done}/{total} steps ({failed} failed)" printed "2147483647/2,147,483,647".
    const en = {
      steps: '{done}/{total} steps ({failed} failed)',
      partial: 'Based on the first {loaded} of {total}',
      counter: '{count} / {max} characters',
      tagged: 'Port {port}, version {version}, {ratio} ratio',
    }
    registerDictionary('en', en)
    expect(
      translate(en, 'steps', undefined, { done: 2147483647, total: 2147483647, failed: 4805 })
    ).toBe('2,147,483,647/2,147,483,647 steps (4,805 failed)')
    expect(translate(en, 'partial', undefined, { loaded: 0, total: 2147483647 })).toBe(
      'Based on the first 0 of 2,147,483,647'
    )
    expect(translate(en, 'counter', undefined, { count: 10294, max: 10000 })).toBe(
      '10,294 / 10,000 characters'
    )
    expect(translate(en, 'counter', undefined, { count: 10294, max: 10000 }, 'vi')).toBe(
      '10.294 / 10.000 characters'
    )
    // Identifiers and fractions are written as they are.
    expect(translate(en, 'tagged', undefined, { port: 8080, version: 1024, ratio: 1234.5 })).toBe(
      'Port 8080, version 1024, 1234.5 ratio'
    )
  })

  it('selects a branch for a count passed as text and shows that text', () => {
    const en = { k: '{count, plural, one {# asset} other {# assets}}' }
    expect(translate(en, 'k', undefined, { count: '1' })).toBe('1 asset')
    expect(translate(en, 'k', undefined, { count: '12,840' })).toBe('12,840 assets')
    expect(translate(en, 'k', undefined, { count: '99+' })).toBe('99+ assets')
  })
})
