import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import { roleDisplayDescription, roleDisplayName } from '@/features/access-control/lib/system-role'
import { conditionLabel } from '@/features/scans/lib/approval-rules'
import { isRoleAtLeast } from '@/lib/permissions'
import { roleKey, roleName } from '../role-key'

const t = (key: string, fallback: string) =>
  ({ 'org.role.remediator': 'Người khắc phục', 'org.systemRole.remediator': 'Người khắc phục' })[
    key
  ] ?? fallback

describe('role keys', () => {
  it('names a renamed role the same for its old and its new key', () => {
    for (const key of ['fixer', 'remediator']) {
      expect(roleName(t, key)).toBe('Người khắc phục')
      expect(roleDisplayName(t, { slug: key, name: 'Remediator', is_system: true })).toBe(
        'Người khắc phục'
      )
    }
    expect(roleKey('fix_lead')).toBe('remediation_lead')
  })

  it('shows the name from the server for a key it does not know', () => {
    const future = { slug: 'field_lead', name: 'Field lead', description: 'New', is_system: true }
    expect(roleDisplayName(t, future)).toBe('Field lead')
    expect(roleDisplayDescription(t, future)).toBe('New')
    expect(roleName(t, 'field_lead', 'Field lead')).toBe('Field lead')
    expect(roleName(t, 'field_lead')).toBe('field_lead')
    expect(roleKey('constructor')).toBe('constructor')
    expect(roleDisplayName(t, { ...future, slug: 'constructor' })).toBe('Field lead')
  })

  it('gives a key it does not know no level', () => {
    expect(isRoleAtLeast('field_lead', 'viewer')).toBe(false)
    expect(isRoleAtLeast('remediator', 'viewer')).toBe(true)
  })
})

/** What would read a role key past role-key.ts, by file. */
export function rawRoleKeys(source: string): string[] {
  const code = source.replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '')
  return [
    ...code.matchAll(/['"`](?:fixer|fix_lead)['"`]|\b(?:fixer|fix_lead)\s*:(?!:)\s*[{'"`\d]/g),
    ...code.matchAll(/org\.role\.\$\{/g),
  ].map((m) => m[0])
}

describe('scan approval rules', () => {
  it('name a built-in role for either key, and an own role by its name', () => {
    const withValues = (key: string, fallback = '', values?: Record<string, unknown>) =>
      `${t(key, fallback)} ${values?.value ?? ''}`
    const chip = (requester_roles: string[]) =>
      conditionLabel(withValues, { requester_roles }, 'requester_roles', { 'role-1': 'Pay team' })
    expect(chip(['fixer'])).toBe(chip(['remediator']))
    expect(chip(['remediator', 'role-1'])).toContain('Người khắc phục')
    expect(chip(['role-1'])).toContain('Pay team')
  })
})

describe('no page reads a role key past role-key.ts', () => {
  it('finds a planted key', () => {
    expect(rawRoleKeys(`if (role === 'fixer') {}`)).toHaveLength(1)
    expect(rawRoleKeys('const rank = { fix_lead: 2 }')).toHaveLength(1)
    expect(rawRoleKeys('t(`org.role.${role}`, role)')).toHaveLength(1)
    expect(rawRoleKeys("// an old key: 'fixer'\n")).toHaveLength(0)
  })

  it('in both apps', () => {
    const root = join(__dirname, '../../..')
    const found: string[] = []
    for (const app of ['src', 'console/src']) {
      for (const f of readdirSync(join(root, app), { recursive: true, encoding: 'utf8' })) {
        if (!/\.tsx?$/.test(f) || f.endsWith('role-key.ts')) continue
        if (/__tests__|\.test\.|api\/generated/.test(f)) continue
        const path = join(root, app, f)
        for (const hit of rawRoleKeys(readFileSync(path, 'utf8'))) {
          found.push(`${relative(root, path)}: ${hit}`)
        }
      }
    }
    expect(found).toEqual([])
  })
})
