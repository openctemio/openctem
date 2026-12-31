/**
 * A framework with more controls than one page of the API: the list holds
 * every control, and the figure above it is the server's count over all of
 * them. A failed read of the assessments is an error, not a list of controls
 * that all read "Not implemented".
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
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

import { I18nProvider } from '@/context/i18n-provider'
import CompliancePage from '../page'

const COUNT = 130
const controls = Array.from({ length: COUNT }, (_, i) => ({
  id: `c${i + 1}`,
  framework_id: 'fw1',
  control_id: `EX-${i + 1}`,
  title: `Example control ${i + 1}`,
  description: '',
  category: '',
  sort_order: i,
  created_at: '2026-01-01T00:00:00Z',
}))
// Every control is assessed as implemented; one has a priority somebody chose.
const assessments = controls.map((c, i) => ({
  id: `a-${c.id}`,
  framework_id: 'fw1',
  control_id: c.id,
  status: 'implemented',
  priority: i === 0 ? 'medium' : undefined,
  evidence_count: 0,
  finding_count: 0,
}))

/** The API gives 100 rows at most, whatever is asked. */
function pageOf<T>(rows: T[], url: string) {
  const page = Number(new URL(url, 'http://x').searchParams.get('page') ?? 1)
  return { data: rows.slice((page - 1) * 100, page * 100), total: rows.length, page, per_page: 100 }
}

// Over all frameworks, of which this list holds one.
const ALL_CONTROLS = 233
let assessmentsFail = false
let assessmentsHang = false
let failFromPage = 1
beforeEach(() => {
  assessmentsFail = false
  assessmentsHang = false
  failFromPage = 1
  exportToCsv.mockClear()
  get.mockReset()
  get.mockImplementation(async (url: string) => {
    if (url.includes('/controls')) return pageOf(controls, url)
    if (url.includes('/assessments')) {
      if (assessmentsHang) return new Promise(() => {})
      const page = Number(new URL(url, 'http://x').searchParams.get('page') ?? 1)
      if (assessmentsFail && page >= failFromPage)
        throw Object.assign(new Error('boom'), { statusCode: 400 })
      return pageOf(assessments, url)
    }
    if (url.includes('/stats')) return { total_frameworks: 8, total_controls: ALL_CONTROLS }
    return {
      data: [
        {
          id: 'fw1',
          name: 'Example framework',
          description: '',
          total_controls: COUNT,
          stats: {
            TotalControls: COUNT,
            Implemented: COUNT,
            Partial: 0,
            NotImplemented: 0,
            NotApplicable: 0,
            NotAssessed: 0,
          },
        },
      ],
      total: 1,
    }
  })
  window.history.replaceState(null, '', '/compliance?tab=controls')
})

function renderPage() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <CompliancePage />
    </SWRConfig>
  )
}

describe('compliance, a framework with 130 controls', () => {
  it('shows an error when only a later page of the assessments fails', async () => {
    assessmentsFail = true
    failFromPage = 2
    renderPage()
    await waitFor(() => expect(screen.getByText(/Couldn't load controls/i)).toBeInTheDocument())
    expect(screen.queryByText('Example control 1')).not.toBeInTheDocument()
  })

  it('lists and exports every control with its own assessment', async () => {
    renderPage()
    await screen.findByText('Example control 1')
    await userEvent.click(screen.getByRole('button', { name: 'Export' }))
    const rows = exportToCsv.mock.calls[0][0] as { controlId: string; status: string }[]
    expect(rows).toHaveLength(COUNT)
    expect(rows.filter((r) => r.status !== 'implemented')).toEqual([])
  })

  it.each(['', '&framework=fw1', '&framework=all'])(
    'counts the listed framework in both figures and names it in the filter (%s)',
    async (param) => {
      window.history.replaceState(null, '', `/compliance?tab=controls${param}`)
      renderPage()
      const implemented = await screen.findByText('130 implemented')
      expect(implemented.closest('a')).toHaveTextContent(/130.*130 implemented/)
      expect(screen.queryByText(String(ALL_CONTROLS))).not.toBeInTheDocument()
      const filter = await screen.findByRole('button', { name: 'Framework: Example framework' })
      expect(screen.queryByRole('button', { name: 'Clear Framework' })).not.toBeInTheDocument()
      // A filter, not an action: the phone keeps it in the Filters sheet.
      expect(filter.closest('[data-slot="list-toolbar-tokens"]')).not.toBeNull()
    }
  )

  it('counts every framework on the Frameworks tab, with no figure of a single one', async () => {
    window.history.replaceState(null, '', '/compliance')
    renderPage()
    expect(await screen.findByText(String(ALL_CONTROLS))).toBeInTheDocument()
    expect(screen.queryByText(/\d+ implemented/)).not.toBeInTheDocument()
  })

  it.each(['loading', 'failed'])('exports nothing while the assessments are %s', async (state) => {
    assessmentsHang = state === 'loading'
    assessmentsFail = state === 'failed'
    renderPage()
    if (state === 'failed') await screen.findByText(/Couldn't load controls/i)
    else await waitFor(() => expect(get.mock.calls.flat().join()).toMatch(/assessments/))
    // The controls are there, only their states are not.
    await waitFor(() => expect(get.mock.calls.flat().join()).toMatch(/controls.*page=2/))
    const button = screen.getByRole('button', { name: 'Export' })
    await userEvent.click(button)
    expect(exportToCsv).not.toHaveBeenCalled()
    expect(button).toBeDisabled()
  })

  it('shows a failed read of the assessments as an error', async () => {
    assessmentsFail = true
    renderPage()
    await waitFor(() => expect(screen.getByText(/Couldn't load controls/i)).toBeInTheDocument())
    // No state per control, nothing to save over it, and no made-up figure.
    expect(screen.queryByText('Example control 1')).not.toBeInTheDocument()
    expect(screen.queryByText('0 implemented')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Actions for/ })).not.toBeInTheDocument()
  })

  it('shows column names, states and priorities in Vietnamese', async () => {
    window.history.replaceState(null, '', '/compliance?tab=controls')
    render(
      <I18nProvider locale="vi">
        <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
          <CompliancePage />
        </SWRConfig>
      </I18nProvider>
    )
    await screen.findByText('Example control 1')
    const table = screen.getByRole('table')
    expect(table).toHaveTextContent(/Biện pháp kiểm soát.*Khung tuân thủ.*Trạng thái.*Ưu tiên/)
    expect(table).toHaveTextContent(/Đã triển khai.*Trung bình/)
    expect(table).not.toHaveTextContent(/Status|Priority|Evidence|Implemented|Medium/)
  })
})
