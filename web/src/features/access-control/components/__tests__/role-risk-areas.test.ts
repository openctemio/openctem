import { describe, expect, it } from 'vitest'
import { renderHook } from '@testing-library/react'
import en from '@/lib/i18n/dictionaries/en/org.json'
import vi from '@/lib/i18n/dictionaries/vi/org.json'
import { Permission } from '@/lib/permissions/constants'
import { useRoleWords } from '../role-risk'

/**
 * Every permission area the server summarises (the part of a permission
 * before ":") has a label in both languages, so a role's summary never shows
 * a raw identifier such as "Ai work".
 */
// The AI permissions were renamed to `ai:...`; the server keeps their areas
// under the earlier families, which have words.
const AI_AREAS = ['access', 'connections', 'knowledge', 'settings', 'triage', 'work']
const SERVER_AREAS = [
  ...new Set([
    ...Object.values(Permission)
      .map((p) => p.split(':')[0])
      .filter((area) => area !== 'ai'),
    ...AI_AREAS.map((a) => `ai_${a}`),
  ]),
]

describe('role summary area labels', () => {
  it('knows the areas the server can send', () => {
    expect(SERVER_AREAS).toContain('ai_work')
  })

  it.each(SERVER_AREAS)('%s has an en and a vi label', (area) => {
    expect((en as Record<string, string>)[`org.roleArea.${area}`]).toBeTruthy()
    expect((vi as Record<string, string>)[`org.roleArea.${area}`]).toBeTruthy()
  })

  it.each(SERVER_AREAS)('%s is read from the catalog, not made up from its id', (area) => {
    const { result } = renderHook(() => useRoleWords())
    expect(result.current.area(area)).toBe((en as Record<string, string>)[`org.roleArea.${area}`])
  })

  it('names the two dashboard areas apart', () => {
    const e = en as Record<string, string>
    expect(e['org.roleArea.dashboard']).not.toBe(e['org.roleArea.dashboards'])
  })
})
