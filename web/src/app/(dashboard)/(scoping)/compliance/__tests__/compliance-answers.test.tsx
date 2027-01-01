/**
 * What the page says about a control is what is stored: a cleared field is
 * sent as cleared, the open findings come with the control, and a figure with
 * no source (evidence, or findings the person may not read) is not shown.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/compliance',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/features/organization/api/use-members', () => ({
  useMembers: () => ({ members: [], isLoading: false }),
}))
const get = vi.fn()
const post = vi.fn()
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: (url: string) => get(url),
  post: (url: string, body: unknown) => post(url, body),
}))

import CompliancePage from '../page'

const control = {
  id: 'c1',
  framework_id: 'fw1',
  control_id: 'EX-1',
  title: 'Example control',
  description: '',
  category: '',
  sort_order: 0,
  created_at: '2026-01-01T00:00:00Z',
}
const assessment = {
  id: 'a1',
  framework_id: 'fw1',
  control_id: 'c1',
  status: 'partial',
  priority: 'high',
  owner: 'Example Owner',
  notes: 'Old note',
  due_date: '2026-03-01T00:00:00Z',
  evidence_count: 0,
}
const page = <T,>(data: T[]) => ({ data, total: data.length, page: 1, per_page: 100 })

let findingCount: number | undefined
beforeEach(() => {
  // jsdom has no scrollIntoView; the select calls it when it opens.
  Element.prototype.scrollIntoView = vi.fn()
  findingCount = 3
  post.mockReset()
  post.mockResolvedValue({})
  get.mockReset()
  get.mockImplementation(async (url: string) => {
    if (url.includes('/controls')) return page([{ ...control, finding_count: findingCount }])
    if (url.includes('/assessments')) return page([assessment])
    if (url.includes('/stats')) return { total_frameworks: 1, total_controls: 1 }
    return page([{ id: 'fw1', name: 'Example framework', description: '', total_controls: 1 }])
  })
  window.history.replaceState(null, '', '/compliance?tab=controls')
})

async function openMenu(item: string) {
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <CompliancePage />
    </SWRConfig>
  )
  await screen.findByText('Example control')
  await userEvent.click(screen.getByRole('button', { name: /^Actions for/ }))
  await userEvent.click(await screen.findByRole('menuitem', { name: item }))
  return screen.findByRole('dialog')
}

describe('compliance answers', () => {
  it('shows the open findings of a control and no evidence figure', async () => {
    const sheet = await openMenu('View details')
    expect(within(sheet).getByText('Open findings').parentElement).toHaveTextContent('3')
    expect(screen.queryByText('Evidence')).not.toBeInTheDocument()
  })

  it('shows no findings figure when the server gives none', async () => {
    findingCount = undefined
    const sheet = await openMenu('View details')
    expect(within(sheet).queryByText('Open findings')).not.toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: /Findings/ })).not.toBeInTheDocument()
  })

  it('sends emptied fields as empty, so the server clears them', async () => {
    const dialog = await openMenu('Update status')
    await userEvent.clear(within(dialog).getByLabelText('Notes'))
    await userEvent.clear(within(dialog).getByLabelText('Due date'))
    await userEvent.click(within(dialog).getByRole('combobox', { name: 'Priority' }))
    await userEvent.click(await screen.findByRole('option', { name: 'Not set' }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1]).toMatchObject({
      status: 'partial',
      priority: '',
      owner: 'Example Owner',
      notes: '',
      due_date: '',
    })
  })
})
