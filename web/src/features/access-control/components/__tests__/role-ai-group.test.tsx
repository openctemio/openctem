/**
 * The AI permissions in the role editor: one group in three parts, plain
 * words in the reader's language, kept removable when the AI module is off.
 */
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { I18nProvider } from '@/context/i18n-provider'
import { EditRoleSheet } from '../edit-role-sheet'
import type { Role } from '@/features/access-control'

const updateRole = vi.hoisted(() => vi.fn().mockResolvedValue(undefined))
const enabled = vi.hoisted(() => ({ ids: ['ai_triage', 'findings'] }))

vi.mock('../../api/use-roles', async (orig) => {
  const perm = (id: string, viewOnly = false) => ({
    id,
    module_id: id.startsWith('ai_') ? 'ai_triage' : 'findings',
    name: `server ${id}`,
    description: '',
    is_active: true,
    view_only: viewOnly,
  })
  const aiModule = (id: string, permissions: ReturnType<typeof perm>[]) => ({
    id,
    name: id,
    description: '',
    icon: '',
    display_order: 1,
    is_active: true,
    permissions,
  })
  const modules = [
    aiModule('ai_triage', [
      perm('ai:runs:read', true),
      perm('ai:work:assign'),
      perm('ai:work:assign_own'),
      perm('ai:knowledge:read', true),
      perm('ai:knowledge:manage'),
      perm('ai:settings:read', true),
      perm('ai:settings:limit'),
      perm('ai:access:manage'),
      perm('ai:connections:manage'),
    ]),
    aiModule('findings', [perm('findings:write')]),
  ]
  return {
    ...(await orig<typeof import('../../api/use-roles')>()),
    usePermissionModules: () => ({ modules, isLoading: false }),
    useUpdateRole: () => ({ updateRole, isUpdating: false }),
  }
})
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({
  useTenantModules: () => ({ moduleIds: enabled.ids, isLoading: false }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => false,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const role = (permissions: string[]) =>
  ({
    id: 'r1',
    name: 'SOC',
    slug: 'soc',
    description: '',
    is_system: false,
    hierarchy_level: 50,
    has_full_data_access: false,
    permissions,
    permission_count: permissions.length,
    created_at: '2026-10-01T00:00:00Z',
    updated_at: '2026-10-01T00:00:00Z',
  }) as unknown as Role

const vn = (ui: ReactNode) => render(<I18nProvider locale="vi">{ui}</I18nProvider>)
const box = (name: string) => screen.getByRole('checkbox', { name })

const open = async (permissions: string[]) => {
  const user = userEvent.setup()
  vn(<EditRoleSheet role={role(permissions)} open onOpenChange={vi.fn()} />)
  await user.click(await screen.findByRole('button', { name: /^AI/ }))
  return user
}

beforeEach(() => {
  enabled.ids = ['ai_triage', 'findings']
  updateRole.mockClear()
})

describe('the AI group of the role editor', () => {
  it('shows three parts, one row per permission, the list notice and the footer', async () => {
    await open(['ai:work:assign'])
    const group = screen.getByTestId('ai-permissions')
    expect(
      within(group)
        .getAllByRole('heading')
        .map((h) => h.textContent)
    ).toEqual(['Dùng AI', 'Kiến thức cho AI', 'Quản lý AI'])
    // Nine rows and no box that ticks the whole group.
    expect(within(group).getAllByRole('checkbox')).toHaveLength(9)
    expect(group).toHaveTextContent('1 trên 9')
    expect(box('Giao phát hiện cho AI')).toBeChecked()
    expect(group).toHaveTextContent('Dùng AI của tổ chức, tính vào hạn mức chung')
    expect(group).toHaveTextContent(
      'Người giữ vai trò còn phải có trong danh sách Ai được dùng AI.'
    )
    expect(group).toHaveTextContent('chỉ chủ sở hữu và quản trị viên')
    expect(group).not.toHaveTextContent(/server |triage/i)
    expect(group).not.toHaveTextContent('Xem việc AI của người khác')
  })

  it('says what "own AI app" also needs, without ticking it', async () => {
    const user = await open([])
    const hint = 'Cần cả quyền Giao phát hiện cho AI'
    expect(screen.queryByText(hint)).toBeNull()
    await user.click(box('Giao việc cho ứng dụng AI của mình'))
    expect(screen.getByText(hint)).toBeInTheDocument()
    expect(box('Giao phát hiện cho AI')).not.toBeChecked()
  })

  it('"All write" leaves the AI management permissions alone', async () => {
    const user = await open([])
    await user.click(screen.getByRole('button', { name: 'Tất cả quyền ghi' }))
    expect(box('Giao phát hiện cho AI')).toBeChecked()
    for (const name of [
      'Tạm dừng AI và hạ giới hạn',
      'Chọn ai được dùng AI',
      'Xem và ngắt kết nối AI của mọi người',
    ])
      expect(box(name)).not.toBeChecked()
  })

  it('finds a permission by its English name in Vietnamese', async () => {
    const user = await open([])
    await user.type(screen.getByRole('searchbox'), 'who can use')
    const group = screen.getByTestId('ai-permissions')
    expect(within(group).getAllByRole('checkbox')).toHaveLength(1)
    expect(box('Chọn ai được dùng AI')).toBeInTheDocument()
  })

  it('keeps AI permissions removable when the AI module is off', async () => {
    enabled.ids = ['findings']
    const user = await open(['ai:work:assign', 'findings:write'])
    expect(box('Giao phát hiện cho AI')).toBeChecked()
    // Held ones and the management ones stay; the rest of the group does not.
    expect(box('Chọn ai được dùng AI')).toBeInTheDocument()
    expect(screen.queryByRole('checkbox', { name: 'Đọc kiến thức AI' })).toBeNull()
    await user.click(box('Giao phát hiện cho AI'))
    // Still there after unticking, so a slip can be undone.
    expect(box('Giao phát hiện cho AI')).not.toBeChecked()
    await user.click(screen.getByRole('button', { name: 'Lưu thay đổi' }))
    await waitFor(() => expect(updateRole).toHaveBeenCalled())
    expect(updateRole.mock.calls[0][0].permissions).toEqual(['findings:write'])
  })
})
