/**
 * useSettingsNav hides what the user cannot open, with the main sidebar's
 * rules: permission, tenant module (fail-open when the API sends no module
 * list).
 */
import { describe, expect, it, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

const state = {
  perms: new Set<string>(),
  moduleIds: [] as string[],
  subModules: {} as Record<string, { slug: string; release_status?: string }[]>,
  limitsApply: undefined as boolean | undefined,
  fetchers: [] as unknown[],
  bootstrap: { isBootstrapped: true, isLoading: false, error: null as Error | null },
  permissionsLoading: false,
}

vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({
    can: (p: string) => state.perms.has(p),
    canAny: (...ps: string[]) => ps.some((p) => state.perms.has(p)),
    isRole: () => false,
    isAnyRole: () => false,
    tenantRole: 'member',
    isLoading: state.permissionsLoading,
  }),
}))
vi.mock('@/context/bootstrap-provider', () => ({
  useBootstrapModules: () => ({ moduleIds: state.moduleIds, modules: [] }),
  useBootstrapContextSafe: () => state.bootstrap,
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ subModules: state.subModules }),
}))
vi.mock('swr', () => ({
  default: (key: string, fetcher: unknown) => {
    state.fetchers.push(fetcher)
    return { data: key === 'bootstrap:limits_apply' ? state.limitsApply : undefined }
  },
}))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, fallback: string) => fallback }),
}))

import { searchSettings } from '@/config/settings-search'
import { useSettingsHome, useSettingsNav } from '../use-settings-nav'
import { Permission } from '@/lib/permissions'

const ids = () =>
  renderHook(() => useSettingsNav()).result.current.flatMap((g) => g.items.map((i) => i.id))
const groupIds = () => renderHook(() => useSettingsNav()).result.current.map((g) => g.id)

beforeEach(() => {
  state.perms = new Set()
  state.moduleIds = []
  state.subModules = {}
  state.limitsApply = undefined
  state.fetchers = []
  state.bootstrap = { isBootstrapped: true, isLoading: false, error: null }
  state.permissionsLoading = false
})

describe('useSettingsNav', () => {
  it('a user with no permissions sees only their own pages', () => {
    expect(groupIds()).toEqual(['membership'])
    expect(ids()).toEqual(['membership', 'my-notifications', 'activity', 'connected-apps'])
  })

  it('lets search find a page by its menu name and its group by the former name', () => {
    state.perms = new Set([Permission.ScansRead, Permission.MembersRead])
    const groups = renderHook(() => useSettingsNav()).result.current
    const found = (query: string) =>
      searchSettings(
        groups.flatMap((g) => g.items),
        query
      ).map((r) => r.itemId)
    // New words (the menu name) and old ones (the page's title).
    expect(found('time windows')).toContain('scan-windows')
    expect(found('scan windows')).toContain('scan-windows')
    expect(found('people and access')).toContain('members')
    expect(found('you in this organization')).toContain('membership')
    expect(groups[0].items[0].menuLabel).toBe('Role')
    expect(groups[0].items[0].label).toBe('Membership')
  })

  it('shows an item only with the permission its route needs', () => {
    state.perms = new Set([Permission.AuditRead, Permission.MembersRead])
    expect(ids()).toContain('audit-log')
    expect(ids()).toContain('members')
    expect(ids()).not.toContain('org-general')
    expect(ids()).not.toContain('roles')
  })

  it('hides items of a disabled module, keeps the rest (Modules page stays)', () => {
    state.perms = new Set([Permission.TeamUpdate, Permission.SLARead, Permission.IntegrationsRead])
    state.moduleIds = ['sla'] // integrations is off
    const visible = ids()
    expect(visible).toContain('sla-policies')
    expect(visible).toContain('modules')
    expect(visible).toContain('risk-scoring') // always on: no module
    expect(visible.filter((i) => ['all-integrations', 'siem', 'api-keys'].includes(i))).toEqual([])
  })

  it('keeps Who can use AI with AI triage off, for who may change it only', () => {
    state.moduleIds = ['integrations'] // ai_triage is off
    state.perms = new Set([Permission.AIAccessManage, Permission.ApiKeysRead])
    expect(ids()).toEqual(expect.arrayContaining(['aiAccess', 'mcp']))
    expect(ids()).not.toContain('ai')
    state.perms = new Set([Permission.SettingsRead, Permission.ApiKeysRead])
    expect(ids()).not.toContain('aiAccess')
  })

  it('no module list from the API shows every permitted item', () => {
    state.perms = new Set([Permission.IntegrationsRead, Permission.TeamUpdate])
    expect(ids()).toContain('risk-scoring')
    expect(ids()).toContain('siem')
  })

  it('lists Usage and limits only while a limit applies to the organization', () => {
    state.perms = new Set([Permission.TeamUpdate])
    expect(ids()).not.toContain('limits') // nothing seeded: hidden
    state.limitsApply = false
    expect(ids()).not.toContain('limits')
    state.limitsApply = true
    expect(ids()).toContain('limits')
  })

  it('reads limits_apply from the bootstrap cache, never from the network', () => {
    state.perms = new Set([Permission.TeamUpdate])
    state.limitsApply = true
    ids()
    expect(state.fetchers.length).toBeGreaterThan(0)
    expect(state.fetchers.every((f) => f === null)).toBe(true)
  })

  it('hides Usage and limits from a user who may not open it', () => {
    state.perms = new Set([Permission.AuditRead])
    state.limitsApply = true
    expect(ids()).not.toContain('limits')
  })
})

describe('useSettingsHome', () => {
  const home = () => renderHook(() => useSettingsHome()).result.current

  it('is General for an owner or administrator', () => {
    state.perms = new Set([Permission.TeamUpdate, Permission.MembersRead])
    expect(home()).toBe('/settings/general')
  })

  it('is a page the person may open, never a refusal, for a member or viewer', () => {
    state.perms = new Set([Permission.FindingsRead, Permission.ScansRead])
    expect(home()).toBe('/settings/me')
    state.perms = new Set()
    expect(home()).toBe('/settings/me')
  })

  it('waits for the permissions instead of guessing', () => {
    state.perms = new Set([Permission.TeamUpdate])
    state.permissionsLoading = true
    expect(home()).toBeUndefined()
    state.permissionsLoading = false
    state.bootstrap = { isBootstrapped: false, isLoading: true, error: null }
    expect(home()).toBeUndefined()
  })

  it('still opens a page when the permissions cannot be read', () => {
    state.bootstrap = { isBootstrapped: false, isLoading: false, error: new Error('down') }
    expect(home()).toBe('/settings/me')
  })
})
