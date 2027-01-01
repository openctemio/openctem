/**
 * Two rows of the console menu never carry the same name, in either language.
 */
import { describe, expect, it } from 'vitest'
import en from '@/lib/i18n/dictionaries/en/admin.json'
import vi from '@/lib/i18n/dictionaries/vi/admin.json'
import { adminNav } from '../config/admin-nav'

describe('console menu names', () => {
  const items = adminNav.flatMap((s) => s.items)

  it.each([
    ['en', en],
    ['vi', vi],
  ])('are all different (%s)', (_, dict) => {
    const names = items.map((i) => (dict as Record<string, string>)[i.i18nKey ?? ''] ?? i.title)
    const twice = names.filter((n, i) => names.indexOf(n) !== i)
    expect(twice).toEqual([])
  })
})
