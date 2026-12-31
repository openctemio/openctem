/**
 * The compliance page loads a framework's controls and assessments
 * only on the Controls tab. The Frameworks tab, the default,
 * shows each framework's own stats and does not need them.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/compliance',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
vi.mock('@/components/layout', () => ({
  Main: ({ children }: { children: React.ReactNode }) => <main>{children}</main>,
}))

const frameworkStats = vi.fn(() => ({
  TotalControls: 4,
  Implemented: 2,
  Partial: 0,
  NotImplemented: 1,
  NotApplicable: 0,
  NotAssessed: 1,
}))
const useFrameworkControls = vi.fn((..._args: unknown[]) => ({ data: undefined, isLoading: false }))
const useAssessments = vi.fn((..._args: unknown[]) => ({ data: undefined }))
vi.mock('@/features/compliance/api/use-compliance-api', () => ({
  useFrameworks: () => ({
    data: {
      data: [
        {
          id: 'fw1',
          name: 'Framework one',
          description: '',
          total_controls: 3,
          // The list carries each framework's stats (include=stats).
          stats: frameworkStats(),
        },
      ],
    },
    isLoading: false,
  }),
  useComplianceStats: () => ({
    data: { total_frameworks: 1, total_controls: 3, overdue_controls: 0 },
  }),
  assessmentsKey: (id: string) => id,
  FRAMEWORKS_KEY: '/api/v1/compliance/frameworks?per_page=50&include=stats',
  useFrameworkControls: (...args: unknown[]) => useFrameworkControls(...args),
  useAssessments: (...args: unknown[]) => useAssessments(...args),
  useUpdateAssessment: () => ({ trigger: vi.fn(), isMutating: false }),
}))

const exportToCsv = vi.fn()
vi.mock('@/hooks/use-csv-export', () => ({
  exportToCsv: (...args: unknown[]) => exportToCsv(...args),
}))

import CompliancePage from '../page'

describe('compliance page requests', () => {
  beforeEach(() => {
    useFrameworkControls.mockClear()
    useAssessments.mockClear()
  })

  it('the Frameworks tab asks for no controls or assessments', () => {
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    for (const call of useFrameworkControls.mock.calls) expect(call[0]).toBe('')
    for (const call of useAssessments.mock.calls) expect(call[0]).toBe('')
  })

  it('a framework card scores from the stats the list carries, with no request of its own', () => {
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    expect(screen.getByText('50%')).toBeTruthy()
  })

  it('a framework with nothing assessed says so instead of "0% compliant"', () => {
    frameworkStats.mockReturnValueOnce({
      TotalControls: 103,
      Implemented: 0,
      Partial: 0,
      NotImplemented: 0,
      NotApplicable: 0,
      NotAssessed: 103,
    })
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    expect(screen.getByText('Not assessed yet')).toBeTruthy()
    expect(screen.queryByText('0%')).toBeNull()
  })

  it('the Controls tab loads the first framework when none is selected', () => {
    window.history.replaceState(null, '', '/compliance?tab=controls')
    render(<CompliancePage />)
    expect(useFrameworkControls).toHaveBeenLastCalledWith('fw1')
    expect(useAssessments).toHaveBeenLastCalledWith('fw1')
  })

  it('the Controls tab loads the selected framework', () => {
    window.history.replaceState(null, '', '/compliance?tab=controls&framework=fw9')
    render(<CompliancePage />)
    expect(useFrameworkControls).toHaveBeenLastCalledWith('fw9')
    expect(useAssessments).toHaveBeenLastCalledWith('fw9')
  })

  it('a framework card tells missing from not assessed, as the list does', () => {
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    // Default stats: 4 controls, 2 implemented, 1 not implemented, 1 not assessed.
    expect(screen.getByText('50%')).toBeTruthy()
    expect(screen.getByText('Missing').parentElement?.textContent).toContain('1 Missing')
    expect(screen.getByText('Not assessed').parentElement?.textContent).toContain('1 Not assessed')
  })

  it('a framework with nothing assessed has no Missing figure, only how many are waiting', () => {
    frameworkStats.mockReturnValueOnce({
      TotalControls: 18,
      Implemented: 0,
      Partial: 0,
      NotImplemented: 0,
      NotApplicable: 0,
      NotAssessed: 18,
    })
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    expect(screen.queryByText('Missing')).toBeNull()
    expect(screen.queryByText('Implemented')).toBeNull()
    expect(screen.getByText('18 controls, none assessed yet')).toBeTruthy()
  })

  it('Export on the Frameworks tab exports the frameworks, not an empty controls list', async () => {
    exportToCsv.mockClear()
    window.history.replaceState(null, '', '/compliance')
    render(<CompliancePage />)
    await userEvent.click(screen.getByRole('button', { name: 'Export' }))
    expect(exportToCsv).toHaveBeenCalledTimes(1)
    const [rows, , filename] = exportToCsv.mock.calls[0]
    expect((rows as unknown[]).length).toBe(1)
    expect(filename).toBe('compliance-frameworks')
  })
})
