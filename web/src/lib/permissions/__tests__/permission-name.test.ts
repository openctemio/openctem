import { describe, expect, it } from 'vitest'
import { describePermissionDenied } from '@/lib/api/permission-denied'
import { Permission } from '../constants'
import { permissionName } from '../permission-name'
import vi from '@/lib/i18n/dictionaries/vi/common.json'

const viCatalog = vi as Record<string, string>
/** The catalog lookup the app does, for Vietnamese. */
const tVi = (key: string, fallback?: string) => viCatalog[key] ?? fallback ?? ''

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

  it('names the thing in Vietnamese too, not only the verb', () => {
    expect(permissionName('ctem:priority_rules:read', tVi)).toBe('Xem quy tắc ưu tiên')
    expect(permissionName('findings:status', tVi)).toBe('Đổi trạng thái của phát hiện')
    expect(permissionName('team:read', tVi)).toBe('Xem tổ chức')
  })

  it('has a Vietnamese name for the thing of every built-in permission', () => {
    const missing = (Object.values(Permission) as string[])
      .filter((code) => code !== 'team:update' && code.includes(':'))
      .map((code) => `common.permission.thing.${code.split(':').slice(0, -1).join('.')}`)
      .filter((key) => !viCatalog[key])
    expect([...new Set(missing)]).toEqual([])
  })

  it('is what no-access notices print', () => {
    const text = describePermissionDenied({ missing_permissions: ['dashboards:org:view'] })
    expect(text).toContain('View organization dashboards')
    expect(text).not.toContain('dashboards:org:view')
  })
})
