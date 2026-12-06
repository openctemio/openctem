import { describe, expect, it } from 'vitest'

/**
 * A sentence the console shows never carries a raw permission code
 * ("you need the scans:content:write permission"): it takes the readable name
 * from `permissionName` through a `{permission}` value.
 */
const CODE_THEN_WORD = /\b[a-z_]+(?::[a-z_]+)+ permission/

describe('dictionaries', () => {
  const files = import.meta.glob('../../i18n/dictionaries/{en,vi}/*.json', {
    eager: true,
  }) as Record<string, { default: Record<string, string> }>

  it('read the permission by name, not by code', () => {
    const bad: string[] = []
    for (const [file, mod] of Object.entries(files)) {
      for (const [key, value] of Object.entries(mod.default)) {
        if (typeof value === 'string' && CODE_THEN_WORD.test(value)) bad.push(`${file} ${key}`)
      }
    }
    expect(bad).toEqual([])
  })
})
