import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { codeNameFrom, codeNameProblem } from '../code-name'

describe('the code name of a capability', () => {
  it.each([
    ['Năng lực thử', 'nang-luc-thu'],
    ['Đánh giá web', 'danh-gia-web'],
    ['My tool', 'my-tool'],
    ['Web / API (v2)', 'web-api-v2'],
    ['3D scan', 'cap-3d-scan'],
    ['  Spaces  ', 'spaces'],
    ['安全', ''],
    ['a'.repeat(49) + ' bc', 'a'.repeat(49)],
  ])('%s becomes %s', (from, to) => {
    expect(codeNameFrom(from)).toBe(to)
    if (to) expect(codeNameProblem(to)).toBeNull()
  })

  it.each([
    ['my_tool', 'form'],
    ['My-tool', 'form'],
    ['3d', 'form'],
    ['tool-', 'form'],
    ['ѕаѕт', 'form'], // Cyrillic letters that look like "sast"
    ['a', 'length'],
    ['a'.repeat(51), 'length'],
    ['admin', 'reserved'],
  ])('%s is refused (%s)', (name, why) => {
    expect(codeNameProblem(name)).toBe(why)
  })

  it('keeps the same rule and reserved names as the API', () => {
    const go = readFileSync(
      join(process.cwd(), '..', 'server/pkg/domain/capability/entity.go'),
      'utf8'
    )
    expect(go).toContain('`^[a-z][a-z0-9-]*[a-z0-9]$|^[a-z]+$`')
    const block = go.slice(go.indexOf('var reservedNames'), go.indexOf('// MaxCustom'))
    const names = [...block.matchAll(/"([a-z]+)": true/g)].map((m) => m[1])
    expect(names.length).toBeGreaterThan(5)
    for (const n of names) expect(codeNameProblem(n)).toBe('reserved')
  })
})
