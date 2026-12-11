import { describe, expect, it } from 'vitest'
import { describePermissionDenied } from '@/lib/api/permission-denied'
import { Permission } from '../constants'
import { permissionName } from '../permission-name'

describe('permissionName', () => {
  it('names the code in the report', () => {
    expect(permissionName('dashboards:org:view')).toBe('View organization dashboards')
  })

  it('reads every built-in permission as words, never as a code', () => {
    const codes = Object.values(Permission) as string[]
    expect(codes.length).toBeGreaterThan(100)
    for (const code of codes) {
      const name = permissionName(code)
      expect(name, code).not.toContain(':')
      expect(name, code).not.toContain('_')
      expect(name.length, code).toBeGreaterThan(3)
    }
  })

  it('names the organization settings permission as managing settings, not changing the team', () => {
    expect(permissionName('team:update')).toBe('Manage organization settings')
  })

  it('still reads a code added later', () => {
    expect(permissionName('widgets:big_things:archive')).toBe('Archive widgets big things')
  })

  it('is what no-access notices print', () => {
    const text = describePermissionDenied({ missing_permissions: ['dashboards:org:view'] })
    expect(text).toContain('View organization dashboards')
    expect(text).not.toContain('dashboards:org:view')
  })
})
