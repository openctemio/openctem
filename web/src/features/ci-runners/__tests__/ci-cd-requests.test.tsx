/**
 * The reads of the Pipelines page (/ci-cd). Every page load pays them, so the
 * notice about refused jobs has one read, with or without a refused job
 * (web/e2e/specs/52-cicd-lists.spec.ts holds the budget in a browser).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { CICDIntegration } from '../components/ci-cd-integration'

const asked: string[] = []
let refusals: unknown = {}
let down = false
let perms: string[] = []

vi.mock('@/lib/api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api/client')>()),
  get: async (url: string) => {
    asked.push(url)
    if (url.startsWith('/api/v1/ci/trust-refusals')) {
      if (down) throw new Error('503')
      return refusals
    }
    if (url.startsWith('/api/v1/ci/pipelines')) return { data: [], total: 0, page: 1, per_page: 20 }
    return { data: [] }
  },
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-123', slug: 'acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => perms.includes(p), isLoading: false }),
}))

const ago = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()
const refused = (lastUsed?: string) => ({
  data: [],
  unverified: {
    data: [
      {
        issuer: 'https://gitlab.example.com',
        reason: 'not_verified',
        cause: 'audience',
        signed: true,
        count: 120,
        first_seen: ago(50),
        last_seen: ago(1),
      },
    ],
    configured_issuers: [
      {
        config_id: 'c1',
        name: 'GitLab acme',
        provider: 'gitlab',
        issuer: 'https://gitlab.example.com',
        enabled: true,
        last_used_at: lastUsed,
      },
    ],
  },
})

async function open() {
  render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <CICDIntegration />
    </SWRConfig>
  )
  await waitFor(() => expect(asked.some((u) => u.includes('/pipelines'))).toBe(true))
  // Anything that waits for an answer before it asks shows up now.
  await new Promise((r) => setTimeout(r, 50))
}

const paths = () => asked.map((u) => u.split('?')[0]).sort()

describe('the reads of the Pipelines page', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/ci-cd')
    asked.length = 0
    down = false
    refusals = { data: [], unverified: { data: [], configured_issuers: [] } }
    perms = ['scans:ci:read', 'scans:ci:write']
  })

  it('are the pipelines and the refused jobs when no job was refused', async () => {
    await open()
    expect(paths()).toEqual(['/api/v1/ci/pipelines', '/api/v1/ci/trust-refusals'])
    expect(screen.queryByTestId('ci-refusal-notice')).not.toBeInTheDocument()
  })

  it('are the same two when a job was refused, and the notice shows', async () => {
    refusals = refused(ago(100))
    await open()
    expect(await screen.findByTestId('ci-refusal-notice')).toHaveTextContent(
      /120 jobs refused since/
    )
    expect(paths()).toEqual(['/api/v1/ci/pipelines', '/api/v1/ci/trust-refusals'])
  })

  it('shows no notice once a job of that connection was accepted again', async () => {
    refusals = refused(ago(0))
    await open()
    expect(screen.queryByTestId('ci-refusal-notice')).not.toBeInTheDocument()
  })

  it('say so when the refused jobs did not load, and Retry asks for them alone', async () => {
    down = true
    await open()
    const notice = await screen.findByTestId('ci-refusal-notice')
    expect(notice).toHaveTextContent('Refused jobs could not be checked.')
    expect(within(notice).queryByRole('link')).not.toBeInTheDocument()
    expect(paths()).toEqual(['/api/v1/ci/pipelines', '/api/v1/ci/trust-refusals'])
    down = false
    asked.length = 0
    await userEvent.click(within(notice).getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.queryByTestId('ci-refusal-notice')).not.toBeInTheDocument())
    expect(paths()).toEqual(['/api/v1/ci/trust-refusals'])
  })

  it('keeps the refused jobs it knows when a later read fails', async () => {
    refusals = refused(ago(100))
    await open()
    await screen.findByText(/120 jobs refused since/)
    down = true
    asked.length = 0
    window.dispatchEvent(new Event('online'))
    await waitFor(() => expect(paths()).toContain('/api/v1/ci/trust-refusals'))
    await new Promise((r) => setTimeout(r, 50))
    expect(screen.getByTestId('ci-refusal-notice')).toHaveTextContent(/120 jobs refused since/)
  })

  it('are the pipelines alone for a member who may only read', async () => {
    perms = ['scans:ci:read']
    down = true
    await open()
    expect(paths()).toEqual(['/api/v1/ci/pipelines'])
    expect(screen.queryByTestId('ci-refusal-notice')).not.toBeInTheDocument()
  })
})
