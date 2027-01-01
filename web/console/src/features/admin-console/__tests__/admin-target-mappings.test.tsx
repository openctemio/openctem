import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import {
  createTargetMapping,
  deleteTargetMapping,
  targetMappingListPath,
  updateTargetMapping,
  useExistingTargetMapping,
  useRegistryTargetPairs,
  useTargetMappingStats,
  useTargetMappings,
} from '../api/use-target-mappings'
import { AdminApiError } from '@console/lib/admin-api/client'
import { useAdmin } from '../components/admin-console-shell'
import { TargetMappingDialog } from '../components/target-mapping-dialog'
import { validateTargetMappingForm } from '../lib/target-mappings'
import type { AdminRole, TargetMapping } from '../types'
import TargetMappingsPage from '@console/app/(console)/scanning/target-mappings/page'

vi.mock('../api/use-target-mappings', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api/use-target-mappings')>()
  return {
    targetMappingListPath: actual.targetMappingListPath,
    createTargetMapping: vi.fn(),
    updateTargetMapping: vi.fn(),
    deleteTargetMapping: vi.fn(),
    useExistingTargetMapping: vi.fn(),
    useRegistryTargetPairs: vi.fn(),
    useTargetMappingTypes: () => ({
      data: {
        target_types: ['url', 'domain'],
        asset_types: ['website', 'domain'],
      },
    }),
    useTargetMappings: vi.fn(),
    useTargetMappingStats: vi.fn(),
  }
})
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: vi.fn(),
  useAdminOrNull: () => null,
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const MAPPING: TargetMapping = {
  id: 'm1',
  target_type: 'url',
  asset_type: 'website',
  priority: 10,
  is_active: true,
  is_primary: true,
  description: 'Primary URL mapping',
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-10-01T00:00:00Z',
}

describe('validateTargetMappingForm', () => {
  it.each([
    ['1', undefined],
    ['1000', undefined],
    ['100', undefined],
    ['0', 'Between 1 and 1000'],
    ['1001', 'Between 1 and 1000'],
    ['-3', 'Between 1 and 1000'],
    ['2.5', 'Enter a whole number'],
    ['', 'Enter a whole number'],
    ['abc', 'Enter a whole number'],
  ])('priority %s', (priority, expected) => {
    expect(validateTargetMappingForm({ priority, description: '' }).priority).toBe(expected)
  })

  it('limits the description to 500 characters', () => {
    expect(
      validateTargetMappingForm({ priority: '10', description: 'a'.repeat(500) }).description
    ).toBeUndefined()
    expect(
      validateTargetMappingForm({ priority: '10', description: 'a'.repeat(501) }).description
    ).toBe('At most 500 characters')
  })
})

describe('targetMappingListPath', () => {
  it('maps the filters onto the API query', () => {
    expect(
      targetMappingListPath({ targetType: 'url', status: 'inactive', page: 2, perPage: 20 })
    ).toBe('/target-mappings?page=2&per_page=20&target_type=url&is_active=false')
    expect(targetMappingListPath({ assetType: 'host', status: 'active' })).toBe(
      '/target-mappings?page=1&per_page=50&asset_type=host&is_active=true'
    )
    expect(targetMappingListPath({})).toBe('/target-mappings?page=1&per_page=50')
  })
})

describe('TargetMappingDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(useExistingTargetMapping).mockReturnValue(undefined)
  })

  it('flags a pair that already exists and does not submit', async () => {
    vi.mocked(useExistingTargetMapping).mockReturnValue(MAPPING)
    const user = userEvent.setup()
    render(
      <TargetMappingDialog open onOpenChange={() => {}} defaultTargetType="url" onSaved={vi.fn()} />
    )
    expect(screen.getByRole('alert')).toHaveTextContent(/already mapped to Web application/)
    const submit = screen.getByRole('button', { name: 'Create mapping' })
    expect(submit).toBeDisabled()
    await user.click(submit)
    expect(createTargetMapping).not.toHaveBeenCalled()
  })

  it('refuses an out-of-range priority before calling the API', async () => {
    const user = userEvent.setup()
    render(
      <TargetMappingDialog open onOpenChange={() => {}} defaultTargetType="url" onSaved={vi.fn()} />
    )
    const priority = screen.getByLabelText('Priority')
    await user.clear(priority)
    await user.type(priority, '0')
    expect(screen.getByText('Between 1 and 1,000')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Create mapping' }))
    expect(createTargetMapping).not.toHaveBeenCalled()
  })

  it('edits without resending an unchanged priority, and the primary switch sets 10', async () => {
    vi.mocked(updateTargetMapping).mockResolvedValue({ ...MAPPING, description: 'Edited' })
    const onSaved = vi.fn()
    const onOpenChange = vi.fn()
    const user = userEvent.setup()
    // A legacy priority outside today's bounds must not block an unrelated edit.
    render(
      <TargetMappingDialog
        open
        onOpenChange={onOpenChange}
        mapping={{ ...MAPPING, priority: 5000, is_primary: false }}
        onSaved={onSaved}
      />
    )
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument() // the pair is read-only
    const description = screen.getByLabelText('Description (optional)')
    await user.clear(description)
    await user.type(description, 'Edited')
    // Every change carries a reason (kept in the audit log): without one the
    // dialog does not call the API.
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(updateTargetMapping).not.toHaveBeenCalled()
    await user.type(screen.getByLabelText('Reason'), 'Reviewed with the scanning team')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() =>
      expect(updateTargetMapping).toHaveBeenCalledWith('m1', {
        is_active: true,
        description: 'Edited',
        reason: 'Reviewed with the scanning team',
      })
    )
    expect(onSaved).toHaveBeenCalled()
    expect(onOpenChange).toHaveBeenCalledWith(false)

    await user.click(screen.getByLabelText('First choice'))
    expect(screen.getByLabelText('Priority')).toHaveValue(10)
  })

  it('explains a conflict reported by the API', async () => {
    vi.mocked(updateTargetMapping).mockRejectedValue(new AdminApiError('conflict', 409))
    const user = userEvent.setup()
    render(<TargetMappingDialog open onOpenChange={() => {}} mapping={MAPPING} onSaved={vi.fn()} />)
    await user.type(screen.getByLabelText('Reason'), 'Reviewed with the scanning team')
    await user.click(screen.getByRole('button', { name: 'Save changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'This target type is already mapped to this asset type.'
    )
  })
})

describe('TargetMappingsPage', () => {
  const asRole = (role: AdminRole) =>
    vi.mocked(useAdmin).mockReturnValue({ id: 'a1', email: 'a@x.test', name: 'A', role })

  const listOf = (data: TargetMapping[]) =>
    vi.mocked(useTargetMappings).mockReturnValue({
      data: { data, total: data.length, page: 1, per_page: 50, total_pages: 1 },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    } as unknown as ReturnType<typeof useTargetMappings>)

  beforeEach(() => {
    vi.clearAllMocks()
    window.history.replaceState(null, '', '/scanning/target-mappings')
    vi.mocked(useTargetMappingStats).mockReturnValue({
      data: {
        total: 1,
        by_target_type: { url: 1 },
        by_asset_type: { website: 1 },
        active_count: 1,
        inactive_count: 0,
      },
      isLoading: false,
      mutate: vi.fn(),
    } as unknown as ReturnType<typeof useTargetMappingStats>)
    vi.mocked(useRegistryTargetPairs).mockReturnValue({
      data: { data: [{ target_type: 'url', asset_type: 'website' }] },
      isLoading: false,
    } as unknown as ReturnType<typeof useRegistryTargetPairs>)
    listOf([MAPPING])
  })

  async function openRowMenu(user: ReturnType<typeof userEvent.setup>) {
    const row = screen.getAllByRole('row').find((r) => r.textContent?.includes('Primary URL'))!
    const buttons = row.querySelectorAll('button')
    await user.click(buttons[buttons.length - 1])
  }

  it('shows a read-only admin no write controls', () => {
    asRole('readonly')
    render(<TargetMappingsPage />)
    expect(screen.getAllByText('Primary URL mapping').length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: /new mapping/i })).not.toBeInTheDocument()
    const row = screen.getAllByRole('row').find((r) => r.textContent?.includes('Primary URL'))!
    expect(row.querySelectorAll('button')).toHaveLength(0)
  })

  it('shows an ops admin no write controls: every change is a super admin decision', () => {
    asRole('ops_admin')
    render(<TargetMappingsPage />)
    expect(screen.queryByRole('button', { name: /new mapping/i })).not.toBeInTheDocument()
    const row = screen.getAllByRole('row').find((r) => r.textContent?.includes('Primary URL'))!
    expect(row.querySelectorAll('button')).toHaveLength(0)
  })

  it('offers a super admin edit, deactivate and delete', async () => {
    asRole('super_admin')
    const user = userEvent.setup()
    render(<TargetMappingsPage />)
    expect(screen.getByRole('button', { name: /new mapping/i })).toBeInTheDocument()
    await openRowMenu(user)
    // The menu's code loads after the page: its items appear a moment later.
    expect(await screen.findByRole('menuitem', { name: 'Edit' })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Deactivate' })).toBeInTheDocument()
    expect(screen.getByRole('menuitem', { name: 'Delete' })).toBeInTheDocument()
  })

  it('deletes only with a reason, which is sent to the API', async () => {
    asRole('super_admin')
    vi.mocked(deleteTargetMapping).mockResolvedValue(undefined)
    const user = userEvent.setup()
    render(<TargetMappingsPage />)
    await openRowMenu(user)
    await user.click(screen.getByRole('menuitem', { name: 'Delete' }))
    const confirm = await screen.findByRole('button', { name: 'Delete' })
    expect(confirm).toBeDisabled()
    await user.type(screen.getByLabelText(/Reason/), 'Duplicate of the registry pair')
    await user.click(confirm)
    await waitFor(() =>
      expect(deleteTargetMapping).toHaveBeenCalledWith('m1', 'Duplicate of the registry pair')
    )
  })

  it('shows the view name without a count of its own, the two filters as toolbar selects', async () => {
    asRole('readonly')
    render(<TargetMappingsPage />)
    expect(screen.getByRole('heading', { name: /All custom mappings/ })).toBeInTheDocument()
    // The count lives in the metric strip and beside the pager, not in the title.
    expect(document.querySelector('[data-slot="list-count"]')).toBeNull()
    expect(screen.queryByText('1 mapping')).not.toBeInTheDocument()
    const toolbar = screen.getByTestId('data-table-toolbar')
    expect(within(toolbar).getByRole('button', { name: /target type/i })).toBeInTheDocument()
    expect(within(toolbar).getByRole('button', { name: /asset type/i })).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Target mappings' })
    const headers = within(table)
      .getAllByRole('columnheader')
      .map((h) => h.textContent?.trim())
      .filter(Boolean)
    expect(headers).toEqual(
      expect.arrayContaining(['Target type', 'Asset type', 'Priority', 'Status', 'Updated'])
    )
  })

  it('puts the status strip after the list on a phone, so the first card comes up', () => {
    asRole('readonly')
    render(<TargetMappingsPage />)
    expect(document.querySelector('[data-slot="metric-strip-frame"]')).toHaveClass(
      'max-md:order-last'
    )
  })

  it('draws the built-in pairs only once the list is known', () => {
    asRole('readonly')
    vi.mocked(useTargetMappings).mockReturnValue({
      data: undefined,
      error: undefined,
      isLoading: true,
      mutate: vi.fn(),
    } as unknown as ReturnType<typeof useTargetMappings>)
    const { unmount } = render(<TargetMappingsPage />)
    expect(screen.queryByText('Built-in pairs')).not.toBeInTheDocument()
    unmount()
    listOf([MAPPING])
    render(<TargetMappingsPage />)
    expect(screen.getByText('Built-in pairs')).toBeInTheDocument()
  })

  it('names the row menu after the pair', () => {
    asRole('super_admin')
    render(<TargetMappingsPage />)
    expect(
      screen.getAllByRole('button', { name: /^Actions for the mapping .+ → Web application$/ })
        .length
    ).toBeGreaterThan(0)
  })

  it('shows a failed read in the table with Retry, the filters staying', async () => {
    asRole('super_admin')
    const mutate = vi.fn()
    vi.mocked(useTargetMappings).mockReturnValue({
      data: undefined,
      error: new Error('boom'),
      isLoading: false,
      mutate,
    } as unknown as ReturnType<typeof useTargetMappings>)
    render(<TargetMappingsPage />)
    expect(
      within(screen.getByTestId('data-table-toolbar')).getByRole('button', {
        name: /target type/i,
      })
    ).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: /retry/i }))
    expect(mutate).toHaveBeenCalled()
  })

  it('explains that an empty list only lacks custom mappings', () => {
    asRole('super_admin')
    listOf([])
    render(<TargetMappingsPage />)
    expect(screen.getByText('No custom mappings')).toBeInTheDocument()
    expect(
      screen.getByText(/built-in pairs already cover the standard asset types/i)
    ).toBeInTheDocument()
  })
})
