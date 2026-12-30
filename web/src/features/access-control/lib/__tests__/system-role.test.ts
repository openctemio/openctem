import { describe, expect, it } from 'vitest'
import { roleDisplayDescription, roleDisplayName, roleRefDisplayName } from '../system-role'

const vi: Record<string, string> = {
  'org.systemRole.owner': 'Chủ sở hữu',
  'org.systemRoleDescription.owner': 'Toàn quyền với mọi thứ, kể cả quản lý nhóm',
}
const t = (key: string, fallback: string) => vi[key] ?? fallback

describe('system role text', () => {
  it('names and describes a built-in role in the console language', () => {
    const owner = { slug: 'owner', name: 'Owner', description: 'Full access', is_system: true }
    expect(roleDisplayName(t, owner)).toBe('Chủ sở hữu')
    expect(roleDisplayDescription(t, owner)).toBe('Toàn quyền với mọi thứ, kể cả quản lý nhóm')
  })

  it('keeps a custom role as its author wrote it, even with a built-in slug', () => {
    const custom = { slug: 'owner', name: 'Kiểm toán viên', description: '', is_system: false }
    expect(roleDisplayName(t, custom)).toBe('Kiểm toán viên')
    expect(roleDisplayDescription(t, custom)).toBeUndefined()
  })

  it('names a built-in role given by id only, whatever the server calls it', () => {
    const en = (_: string, fallback: string) => fallback
    const stored = { id: '00000000-0000-0000-0000-000000000011', name: 'Fixer' }
    expect(roleRefDisplayName(en, stored)).toBe('Remediator')
    expect(roleRefDisplayName(en, { id: 'b7c1', name: 'Fixer' })).toBe('Fixer')
  })
})
