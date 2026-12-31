/** Routing rule conditions read as words; the request still carries the keys. */
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { I18nProvider } from '@/context/i18n-provider'

const api = vi.hoisted(() => ({ create: vi.fn() }))
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: vi.fn().mockResolvedValue({ kind: 'assignment', suggestions: [] }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/teams',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { slug: 'acme' } }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: ReactNode }) => <>{children}</>,
  useHasPermission: () => true,
  useCanMutate: () => true,
}))
vi.mock('@/features/access-control', async (orig) => ({
  ...(await orig<typeof import('@/features/access-control')>()),
  useAssignmentRules: () => ({
    assignmentRules: [
      {
        id: 'r1',
        name: 'Servers',
        priority: 0,
        is_active: true,
        target_group_id: 'g1',
        conditions: {
          asset_type: ['host', 'ip_address', 'cloud_resource', 'api_endpoint'],
          finding_severity: ['critical'],
        },
      },
    ],
    isLoading: false,
    isError: false,
    mutate: vi.fn(),
  }),
  useCreateAssignmentRule: () => ({ createAssignmentRule: api.create, isCreating: false }),
  useDeleteAssignmentRule: () => ({ deleteAssignmentRule: vi.fn(), isDeleting: false }),
  useGroups: () => ({ groups: [{ id: 'g1', name: 'Platform' }] }),
}))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

Element.prototype.scrollIntoView ??= () => {}

const { AssignmentRulesSection } = await import('../assignment-rules-section')

const RAW = /\b(host|ip_address|ip address|cloud_resource|cloud resource|api_endpoint|critical)\b/

describe('routing rule conditions', () => {
  it('shows no raw key in Vietnamese and still sends the key', async () => {
    const user = userEvent.setup()
    render(
      <I18nProvider locale="vi">
        <AssignmentRulesSection
          frame={(action, content) => (
            <>
              {action}
              {content}
            </>
          )}
        />
      </I18nProvider>
    )
    expect((await screen.findAllByText(/Máy chủ/)).length).toBeGreaterThan(0)
    expect(document.body.textContent).not.toMatch(RAW)

    await user.click(screen.getAllByRole('button', { name: /Tạo quy tắc/ })[0])
    const dialog = await screen.findByRole('dialog')
    expect(dialog.textContent).not.toMatch(RAW)
    await user.type(within(dialog).getByLabelText('Tên'), 'Hosts')
    await user.click(within(dialog).getByRole('button', { name: 'Máy chủ' }))
    await user.click(within(dialog).getByRole('button', { name: 'Nghiêm trọng' }))
    await user.click(within(dialog).getByRole('combobox'))
    await user.click(await screen.findByRole('option', { name: 'Platform' }))
    await user.click(within(dialog).getByRole('button', { name: /Tạo quy tắc/ }))

    expect(api.create).toHaveBeenCalledWith(
      expect.objectContaining({
        conditions: { asset_type: ['host'], finding_severity: ['critical'] },
      })
    )
  })
})
