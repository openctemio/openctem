/**
 * UX-379: on a phone (390 px) an exception is a card that opens on a tap and
 * carries the row's menu, so a pending exception can be opened, approved and
 * rejected (with its reason) there as in the table.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'

const triggerApprove = vi.hoisted(() => vi.fn())
const triggerReject = vi.hoisted(() => vi.fn())
const detail = vi.hoisted(() => ({
  current: undefined as Record<string, unknown> | undefined,
  error: undefined as Error | undefined,
}))
const me = vi.hoisted(() => ({ id: undefined as string | undefined }))

const rule = {
  id: 'r-1',
  name: 'Ignore staging scanner noise',
  status: 'pending',
  requested_by: 'user-asker',
  suppression_type: 'false_positive',
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
}

vi.mock('@/features/remediation-hub/api/use-owner-names', () => ({
  useOwnerNames: () => ({ user: () => undefined }),
}))
vi.mock('@/features/exceptions', async (orig) => {
  const real = await orig<typeof import('@/features/exceptions')>()
  return {
    ...real,
    useSuppression: (id: string | undefined) => ({
      data: id ? detail.current : undefined,
      error: id ? detail.error : undefined,
    }),
    useSuppressions: () => ({
      data: { data: [rule] },
      isLoading: false,
      error: undefined,
      mutate: vi.fn(),
    }),
    useApproveSuppression: () => ({ trigger: triggerApprove, isMutating: false }),
    useMarkSuppressionReviewed: () => ({ trigger: vi.fn() }),
    useRejectSuppression: () => ({ trigger: triggerReject, isMutating: false }),
    useDeleteSuppression: () => ({ trigger: vi.fn(), isMutating: false }),
    SuppressionFormDialog: () => null,
    SuppressionDetailSheet: ({
      open,
      rule: r,
    }: {
      open: boolean
      rule: { name: string } | null
    }) => (open && r ? <div role="dialog" aria-label={`Exception ${r.name}`} /> : null),
    SuppressionApprovePreview: () => <p>preview</p>,
  }
})
vi.mock('@/features/shared/components/self-approve-dialog', () => ({
  SelfApproveDialog: ({ open }: { open: boolean }) =>
    open ? <div role="dialog">approve your own</div> : null,
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  Can: ({ children }: { children: React.ReactNode }) => <>{children}</>,
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/exceptions',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => me.id }))

import ExceptionsPage from '../page'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const setWidth = (value: number) =>
  Object.defineProperty(window, 'innerWidth', { configurable: true, value })

const card = (container: HTMLElement) =>
  container.querySelector('[data-slot="mobile-card"]') as HTMLElement

// The table stays in the page, hidden by its class: only the card is asked.
const menuOf = (container: HTMLElement) =>
  within(card(container)).getByRole('button', { name: 'Actions for Ignore staging scanner noise' })

async function pick(container: HTMLElement, item: 'Approve' | 'Reject') {
  await userEvent.click(menuOf(container))
  // An anchored menu or the sheet from the bottom: the same item either way.
  await userEvent.click(await screen.findByRole('menuitem', { name: item }))
}

describe('Exceptions on a phone', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    detail.current = { ...rule }
    detail.error = undefined
    me.id = undefined
    setWidth(390)
  })
  afterEach(() => setWidth(1440))

  it('draws each exception as a card in place of the table', () => {
    const { container } = render(<ExceptionsPage />)
    expect(container.querySelector('table')?.closest('.hidden')).not.toBeNull()
    expect(card(container)).toHaveTextContent('Ignore staging scanner noise')
    expect(card(container)).toHaveTextContent('Pending')
  })

  it('opens the exception on a tap of the card', async () => {
    const { container } = render(<ExceptionsPage />)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await userEvent.click(within(card(container)).getByText('Ignore staging scanner noise'))
    expect(
      await screen.findByRole('dialog', { name: 'Exception Ignore staging scanner noise' })
    ).toBeInTheDocument()
  })

  it('opens the exception from the keyboard', async () => {
    const { container } = render(<ExceptionsPage />)
    card(container).focus()
    await userEvent.keyboard('{Enter}')
    expect(
      await screen.findByRole('dialog', { name: 'Exception Ignore staging scanner noise' })
    ).toBeInTheDocument()
  })

  it('approves from the card menu', async () => {
    triggerApprove.mockResolvedValue({ applied_findings: 0 })
    const { container } = render(<ExceptionsPage />)
    await pick(container, 'Approve')
    const dialog = await screen.findByRole('alertdialog', {
      name: 'Approve the exception "Ignore staging scanner noise"?',
    })
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(triggerApprove).toHaveBeenCalledTimes(1))
    expect(toast.success).toHaveBeenCalledWith('Exception approved.')
  })

  it('rejects from the card menu with a reason', async () => {
    triggerReject.mockResolvedValue(undefined)
    const { container } = render(<ExceptionsPage />)
    await pick(container, 'Reject')
    const dialog = await screen.findByRole('dialog', { name: 'Reject exception' })
    await userEvent.type(
      within(dialog).getByRole('textbox', { name: 'Reason for rejection' }),
      'Not a false positive'
    )
    await userEvent.click(within(dialog).getByRole('button', { name: 'Reject' }))
    await waitFor(() =>
      expect(triggerReject).toHaveBeenCalledWith({ reason: 'Not a false positive' })
    )
  })

  it('does not open the exception when the menu is pressed', async () => {
    const { container } = render(<ExceptionsPage />)
    await userEvent.click(menuOf(container))
    expect(await screen.findByRole('menuitem', { name: 'Reject' })).toBeInTheDocument()
    expect(
      screen.queryByRole('dialog', { name: 'Exception Ignore staging scanner noise' })
    ).not.toBeInTheDocument()
  })
})
