/**
 * A control nobody assessed is "Not assessed", with no priority: in the list,
 * the filter and the export. It was shown, filtered and exported as "Not
 * implemented", with a "Medium" priority nobody had chosen.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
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
const get = vi.fn()
vi.mock('@/lib/api/client', async (orig) => ({
  ...(await orig<typeof import('@/lib/api/client')>()),
  get: (url: string) => get(url),
}))
const exportToCsv = vi.fn()
vi.mock('@/hooks/use-csv-export', () => ({
  exportToCsv: (...args: unknown[]) => exportToCsv(...args),
}))

import CompliancePage from '../page'

const controls = Array.from({ length: 11 }, (_, i) => ({
  id: `c${i + 1}`,
  framework_id: 'fw1',
  control_id: `EX-${i + 1}`,
  title: `Example control ${i + 1}`,
  description: '',
  category: '',
  sort_order: i,
  created_at: '2026-01-01T00:00:00Z',
}))
// Four of the eleven were assessed, all as not implemented.
const assessments = controls.slice(0, 4).map((c) => ({
  id: `a-${c.id}`,
  framework_id: 'fw1',
  control_id: c.id,
  status: 'not_implemented',
  priority: 'high',
  evidence_count: 0,
  finding_count: 0,
}))
const page = <T,>(data: T[]) => ({ data, total: data.length, page: 1, per_page: 100 })

beforeEach(() => {
  exportToCsv.mockClear()
  get.mockReset()
  get.mockImplementation(async (url: string) => {
    if (url.includes('/controls')) return page(controls)
    if (url.includes('/assessments')) return page(assessments)
    if (url.includes('/stats')) return { total_frameworks: 1, total_controls: 11 }
    return page([
      {
        id: 'fw1',
        name: 'Example framework',
        description: '',
        total_controls: 11,
        stats: {
          TotalControls: 11,
          Implemented: 0,
          Partial: 0,
          NotImplemented: 4,
          NotApplicable: 0,
          NotAssessed: 7,
        },
      },
    ])
  })
})

function open(query: string) {
  window.history.replaceState(null, '', `/compliance?tab=controls${query}`)
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <CompliancePage />
    </SWRConfig>
  )
}

type Row = { controlId: string }
type Column = { header: string; accessor: (r: Row) => string }
async function exported() {
  await userEvent.click(screen.getByRole('button', { name: 'Export' }))
  const [rows, columns] = exportToCsv.mock.calls[0] as [Row[], Column[]]
  const cell = (r: Row, header: string) => columns.find((c) => c.header === header)?.accessor(r)
  return rows.map((r) => [r.controlId, cell(r, 'Status'), cell(r, 'Priority')])
}

describe('a control without an assessment', () => {
  it('is not found among the controls that are not implemented', async () => {
    open('&status=not_implemented')
    await screen.findByText('Example control 1')
    expect((await exported()).map((r) => r[0])).toEqual(['EX-1', 'EX-2', 'EX-3', 'EX-4'])
  })

  it('has a filter of its own and is exported as not assessed, without a priority', async () => {
    open('&status=not_assessed')
    await screen.findByText('Example control 5')
    expect(screen.queryByText('Example control 1')).not.toBeInTheDocument()
    const rows = await exported()
    expect(rows).toHaveLength(7)
    for (const r of rows) expect(r.slice(1)).toEqual(['Not assessed', ''])
  })

  it('shows neither "Not implemented" nor a priority in the list', async () => {
    open('')
    const row = (await screen.findByText('Example control 5')).closest('tr') as HTMLElement
    expect(within(row).getByText('Not assessed')).toBeInTheDocument()
    expect(within(row).queryByText('Not implemented')).not.toBeInTheDocument()
    expect(within(row).queryByText('Medium')).not.toBeInTheDocument()
    const assessed = screen.getByText('Example control 1').closest('tr') as HTMLElement
    expect(within(assessed).getByText('Not implemented')).toBeInTheDocument()
    expect(within(assessed).getByText('High')).toBeInTheDocument()
  })
})
