import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

// The body GET /scan-runs/{id} really sends: written by the API's
// TestRunResponse_WebFixture from the handler's own response.
import apiRun from './fixtures/scan-run.api.json'
import { RunDetailSheet } from '../run-detail-sheet'

const getMock = vi.fn()
const postMock = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (url: string) => getMock(url),
  post: (url: string, body: unknown) => postMock(url, body),
}))
let canWrite = true
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  useHasPermission: () => canWrite,
}))

// The sheet's own reads are under test; its sections are stubs.
vi.mock('next/dynamic', () => ({
  default: () =>
    function RunMapStub({ runId }: { runId: string }) {
      return <div data-testid="run-map">{runId}</div>
    },
}))
vi.mock('../run-stage-lanes', () => ({ RunStageLanes: () => null }))
vi.mock('../run-timeline', () => ({ RunTimeline: () => null }))
vi.mock('../run-tasks-table', () => ({ RunTasksTable: () => null }))
vi.mock('../run-scope-decisions', () => ({
  RunScopeDecisions: () => <div data-testid="why-allowed" />,
}))

const renderSheet = (runId: string) =>
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <RunDetailSheet runId={runId} onOpenChange={() => {}} />
    </SWRConfig>
  )

describe('RunDetailSheet on the real run response', () => {
  beforeEach(() => getMock.mockReset())

  it('draws the run map for a run the API returns with step runs', async () => {
    expect(apiRun.scan_run_steps.length).toBeGreaterThan(0)
    getMock.mockResolvedValue(apiRun)
    renderSheet(apiRun.id)

    expect(await screen.findByTestId('run-map')).toHaveTextContent(apiRun.id)
    expect(screen.getByText('Run map')).toBeInTheDocument()
    expect(getMock).toHaveBeenCalledWith(`/api/v1/scan-runs/${apiRun.id}`)
  })

  it('leaves the run map out for a run without step runs', async () => {
    const { scan_run_steps: _steps, ...withoutSteps } = apiRun
    getMock.mockResolvedValue(withoutSteps)
    renderSheet(apiRun.id)

    expect(await screen.findByText('Timeline')).toBeInTheDocument()
    expect(screen.queryByTestId('run-map')).not.toBeInTheDocument()
  })
})

// A run in progress could be canceled only from its scan's page: the Runs
// list's sheet (quick scans, retests, older runs) had no way to stop it.
describe('RunDetailSheet: cancel a run in progress', () => {
  beforeEach(() => {
    getMock.mockReset()
    postMock.mockReset()
    canWrite = true
  })

  it('cancels after asking', async () => {
    getMock.mockResolvedValue({ ...apiRun, status: 'running', completed_at: undefined })
    postMock.mockResolvedValue({})
    renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    await userEvent.click(screen.getByRole('button', { name: 'More actions' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Cancel run' }))
    expect(postMock).not.toHaveBeenCalled()
    await userEvent.click(
      within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Cancel run' })
    )
    expect(postMock).toHaveBeenCalledWith(`/api/v1/scan-runs/${apiRun.id}/cancel`, {})
  })

  it('offers no cancel for a finished run or without scans:write', async () => {
    getMock.mockResolvedValue({ ...apiRun, status: 'completed' })
    const { unmount } = renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    // No cancel to offer and the full-page link is its own icon: no menu at all.
    expect(screen.queryByRole('button', { name: 'More actions' })).not.toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Cancel run' })).not.toBeInTheDocument()
    unmount()

    canWrite = false
    getMock.mockResolvedValue({ ...apiRun, status: 'running' })
    renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    // No cancel to offer and the full-page link is its own icon: no menu at all.
    expect(screen.queryByRole('button', { name: 'More actions' })).not.toBeInTheDocument()
    expect(screen.queryByRole('menuitem', { name: 'Cancel run' })).not.toBeInTheDocument()
  })
})

// A quick scan whose targets are all excluded leaves a blocked run: its page
// says why in plain words, not only "Blocked".
describe('RunDetailSheet: a blocked run says why', () => {
  beforeEach(() => getMock.mockReset())

  it('says the reason once, and the code only in the details', async () => {
    getMock.mockResolvedValue({
      ...apiRun,
      status: 'blocked',
      refusal_code: 'ALL_TARGETS_EXCLUDED',
      error_message: 'Every target of this scan is excluded by scope; nothing to scan.',
    })
    renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    expect(
      screen.getByText('Blocked: every target is excluded by your scope rules')
    ).toBeInTheDocument()
    // The server message only restates the reason: it is not appended.
    expect(screen.queryByText(/nothing to scan/)).not.toBeInTheDocument()
    expect(screen.getAllByText(/excluded by/)).toHaveLength(1)
    expect(screen.getByText('ALL_TARGETS_EXCLUDED')).toBeInTheDocument()
  })

  it('keeps a server message that says more than the reason', async () => {
    getMock.mockResolvedValue({
      ...apiRun,
      status: 'blocked',
      refusal_code: 'ALL_TARGETS_EXCLUDED',
      error_message: 'Excluded: app.example.com (exclusion from the vendor list), db.example.com',
    })
    renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    expect(
      screen.getByText('Blocked: every target is excluded by your scope rules')
    ).toBeInTheDocument()
    expect(screen.getByText(/vendor list/)).toBeInTheDocument()
  })
})

// The record is the organization's scope configuration: only a reader of
// scope or of programs is offered it (the API enforces the same).
describe('RunDetailSheet: why this was allowed', () => {
  beforeEach(() => {
    getMock.mockReset()
    canWrite = true
  })

  it('is shown to a reader of the scope and left out for others', async () => {
    getMock.mockResolvedValue(apiRun)
    const { unmount } = renderSheet(apiRun.id)
    expect(await screen.findByText('Why this was allowed')).toBeInTheDocument()
    expect(screen.getByTestId('why-allowed')).toBeInTheDocument()
    unmount()
    canWrite = false
    renderSheet(apiRun.id)
    await screen.findByText('Timeline')
    expect(screen.queryByText('Why this was allowed')).not.toBeInTheDocument()
  })
})
