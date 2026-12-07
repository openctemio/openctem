import { describe, it, expect } from 'vitest'
import { getDictionary, translate, getDirFromLocale } from '../i18n'
import { en, vi } from '../i18n/dictionaries'

describe('i18n translate', () => {
  it('resolves a key from the requested locale catalog', () => {
    const vi = getDictionary('vi')
    expect(translate(vi, 'nav.group.scoping')).toBe('Xác định phạm vi')
    expect(translate(vi, 'common.cancel')).toBe('Hủy')
  })

  it('falls back to English when a key is missing from a non-English catalog', () => {
    const vi = getDictionary('vi')
    // A key present in en but (hypothetically) absent from vi resolves to en.
    const partial = { ...vi }
    delete (partial as Record<string, string>)['common.save']
    expect(translate(partial, 'common.save')).toBe('Save')
  })

  it('falls back to the provided fallback, then the key, when absent everywhere', () => {
    const en = getDictionary('en')
    expect(translate(en, 'does.not.exist', 'My Fallback')).toBe('My Fallback')
    expect(translate(en, 'does.not.exist')).toBe('does.not.exist')
  })

  it('interpolates {vars}', () => {
    const en = getDictionary('en')
    expect(translate(en, 'common.rowsExported', undefined, { count: 42 })).toBe('Exported 42 rows')
    const vi = getDictionary('vi')
    expect(translate(vi, 'common.rowsExported', undefined, { count: 42 })).toBe('Đã xuất 42 dòng')
  })

  it('getDictionary falls back to English for an untranslated locale (ar) and strips region', () => {
    expect(getDictionary('ar')).toEqual(getDictionary('en'))
    expect(translate(getDictionary('vi-VN'), 'nav.group.settings')).toBe('Cài đặt')
  })

  it('RTL direction still derives from locale (ar) independent of translation', () => {
    expect(getDirFromLocale('ar')).toBe('rtl')
    expect(getDirFromLocale('vi')).toBe('ltr')
  })

  // Guards catalog drift: every English key must have a Vietnamese translation
  // (and vice-versa), and no value may be left empty.
  it('en and vi catalogs have identical, non-empty keys', () => {
    const enKeys = Object.keys(en).sort()
    const viKeys = Object.keys(vi).sort()
    expect(viKeys).toEqual(enKeys)
    for (const k of enKeys) {
      expect((en as Record<string, string>)[k]).not.toBe('')
      expect((vi as Record<string, string>)[k]).not.toBe('')
    }
  })
})

describe('i18n plurals', () => {
  const dict = {
    a: '{n, plural, one {# finding} other {# findings}}',
    b: '{f, plural, =0 {No findings} one {# finding} other {# findings}} on {a, plural, one {# asset} other {# assets}}',
    c: '{n, plural, other {# mục}}',
  }
  it('picks one and other', () => {
    expect(translate(dict, 'a', undefined, { n: 1 })).toBe('1 finding')
    expect(translate(dict, 'a', undefined, { n: 5 })).toBe('5 findings')
    expect(translate(dict, 'a', undefined, { n: 0 })).toBe('0 findings')
  })
  it('handles =0 and several blocks in one string', () => {
    expect(translate(dict, 'b', undefined, { f: 1, a: 1 })).toBe('1 finding on 1 asset')
    expect(translate(dict, 'b', undefined, { f: 5, a: 2 })).toBe('5 findings on 2 assets')
    expect(translate(dict, 'b', undefined, { f: 0, a: 3 })).toBe('No findings on 3 assets')
  })
  it('a language with only other never says one', () => {
    expect(translate(dict, 'c', undefined, { n: 1 })).toBe('1 mục')
  })
  it('groups thousands and leaves a block with a missing number alone', () => {
    expect(translate(dict, 'a', undefined, { n: 1234 })).toBe('1,234 findings')
    expect(translate(dict, 'a')).toContain('plural')
  })
})

describe('plural blocks with placeholders in a branch', () => {
  const key = 'serverText.asset.discovered_many.body'
  const vars = { count: 25, names: 'a.example.com, b.example.com', edge: 'edge.example.net' }

  it('renders the real server message without leftover braces (en)', () => {
    const out = translate(en, key, undefined, { ...vars, more: 20, shared_count: 3 }, 'en')
    expect(out).toBe(
      '25 new internet-facing assets were discovered, including: a.example.com, b.example.com and 20 more (3 of them on a shared provider edge, edge.example.net).'
    )
  })

  it('renders the real server message without leftover braces (vi)', () => {
    const out = translate(vi, key, undefined, { ...vars, more: 20, shared_count: 3 }, 'vi')
    expect(out).toContain('và 20 tài sản khác')
    expect(out).toContain('(3 tài sản nằm trên biên dùng chung của nhà cung cấp, edge.example.net)')
    expect(out).not.toMatch(/[{}]|plural/)
  })

  it('drops the empty =0 branches', () => {
    const out = translate(en, key, undefined, { ...vars, more: 0, shared_count: 0 }, 'en')
    expect(out).toBe(
      '25 new internet-facing assets were discovered, including: a.example.com, b.example.com.'
    )
  })

  it('keeps # for the block it belongs to, also when blocks nest', () => {
    const dict = {
      k: '{a, plural, one {# row} other {# rows, {b, plural, one {# bad} other {# bad ones}}}}',
    }
    expect(translate(dict, 'k', undefined, { a: 4, b: 1 }, 'en')).toBe('4 rows, 1 bad')
    expect(translate(dict, 'k', undefined, { a: 1, b: 1 }, 'en')).toBe('1 row')
  })

  it('leaves a block whose count is not passed, and a broken block, as they are', () => {
    expect(translate({ k: '{n, plural, other {# x}}' }, 'k', undefined, {}, 'en')).toBe(
      '{n, plural, other {# x}}'
    )
  })
})

// Guard: no catalogue string may show a template to the reader once its
// variables are filled. Every name used in a string gets a sample value.
describe('every catalogue string renders without leftover templates', () => {
  const LITERAL = new Set(['importMappings.transform.noVars'])
  for (const [code, dict] of [
    ['en', en],
    ['vi', vi],
  ] as const) {
    it(`${code}: no plural block or placeholder survives`, () => {
      const bad: string[] = []
      for (const [key, str] of Object.entries(dict)) {
        if (LITERAL.has(key)) continue
        const names = new Set([...str.matchAll(/\{(\w+)[,}]/g)].map((m) => m[1]))
        const vars: Record<string, string | number> = {}
        for (const n of names) vars[n] = 3
        const out = translate(dict, key, undefined, vars, code)
        if (/\{\w+(,|\})|plural,/.test(out)) bad.push(`${key}: ${out.slice(0, 120)}`)
      }
      expect(bad).toEqual([])
    })
  }
})
