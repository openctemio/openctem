/**
 * A job with the wrong audience is easy to see and to fix
 * (server/docs/specs/ci-wrong-audience.md, R2, R6, R7, R8).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CIConnections } from '../components/ci-connections'
import { CIRefusalNotice } from '../components/ci-refusals'
import viScans from '@/lib/i18n/dictionaries/vi/scans.json'

let trust: unknown[] = []
let records: unknown[] = []
let perms: string[] = []
let failed: string[] = []
const again = vi.fn()
const asked = vi.fn()
const copy = vi.fn(async (_text: string) => true)

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useTrustConfigs: () => ({ data: { data: trust }, isLoading: false, mutate: vi.fn() }),
  useTrustRefusals: () =>
    failed.includes('rules')
      ? { error: new Error('503'), isLoading: false, mutate: again }
      : {
          data: { data: [], unverified: { data: records, configured_issuers: trust } },
          isLoading: false,
          mutate: again,
        },
  useUnverifiedRefusals: ({ enabled = true }: { enabled?: boolean } = {}) => {
    asked(enabled)
    if (enabled && failed.includes('tokens'))
      return { error: new Error('503'), isLoading: false, mutate: again }
    return { data: enabled ? { data: records } : undefined, isLoading: false, mutate: again }
  },
  useCISettings: () => ({ data: { require_oidc: true }, mutate: vi.fn() }),
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-123', slug: 'acme', role: 'owner' } }),
}))
vi.mock('@/lib/permissions', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: (p: string) => perms.includes(p), isLoading: false }),
}))
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: (t: string) => copy(t) }))

const HOUR = 3_600_000
const ago = (h: number) => new Date(Date.now() - h * HOUR).toISOString()
const gitlab = (over: object = {}) => ({
  id: 'c1',
  name: 'GitLab acme',
  provider: 'gitlab',
  issuer: 'https://gitlab.example.com',
  audience: 'openctem:tenant:t-123',
  enabled: true,
  last_used_at: ago(100),
  rules: { owners: ['acme'] },
  ...over,
})
const record = (over: object = {}) => ({
  issuer: 'https://gitlab.example.com',
  reason: 'not_verified',
  cause: 'audience',
  signed: true,
  count: 120,
  first_seen: ago(50),
  last_seen: ago(1),
  ...over,
})

describe('a job with the wrong audience', () => {
  beforeEach(() => {
    window.history.replaceState({}, '', '/ci-cd?tab=connections')
    trust = [gitlab()]
    records = [record()]
    perms = ['scans:ci:read', 'scans:ci:write']
    failed = []
    again.mockClear()
    asked.mockClear()
    copy.mockClear()
  })

  it('warns in the sentence and the row when the last job was refused', () => {
    render(<CIConnections />)
    expect(screen.getByTestId('ci-connections-status')).toHaveTextContent(/120 jobs refused since/)
    expect(screen.getByTestId('ci-trust-refused')).toHaveTextContent('120 refused')
    // The accepted job stays in sight.
    expect(screen.getByTestId('ci-trust-health')).toHaveTextContent('Last accepted job')
    expect(screen.queryByTestId('ci-connections-refused-before')).not.toBeInTheDocument()
  })

  it('has the arrow of every row at the right edge, whatever the row says', () => {
    trust = [gitlab(), gitlab({ id: 'c2', name: 'GitLab beta', last_used_at: undefined })]
    render(<CIConnections />)
    for (const health of screen.getAllByTestId('ci-trust-health')) {
      expect(health.lastElementChild?.tagName).toBe('svg')
      expect(health.lastElementChild).toHaveClass('ml-auto', 'shrink-0')
    }
  })

  it('has one Vietnamese word for an accepted job', () => {
    const job = Object.entries(viScans).filter(([k]) => k.startsWith('scans.ci.'))
    expect(job.filter(([, text]) => /job được nhận/i.test(text))).toEqual([])
  })

  it('says it works, with the refusals before that, once a job was accepted again', () => {
    trust = [gitlab({ last_used_at: ago(0.5) })]
    render(<CIConnections />)
    const status = screen.getByTestId('ci-connections-status')
    expect(status).toHaveTextContent('1 connection working')
    expect(status).not.toHaveTextContent('refused')
    expect(screen.queryByTestId('ci-trust-refused')).not.toBeInTheDocument()
    expect(screen.getByTestId('ci-connections-refused-before')).toHaveTextContent(
      '120 refused before that'
    )
  })

  it('does not let another connection hide it', () => {
    trust = [
      gitlab(),
      gitlab({ id: 'c2', name: 'Other', issuer: 'https://ci.example.org', last_used_at: ago(0) }),
    ]
    render(<CIConnections />)
    expect(screen.getByTestId('ci-connections-status')).toHaveTextContent(/120 jobs refused since/)
  })

  it('ignores tokens nobody signed, old refusals and connections that are off', () => {
    records = [
      record({ cause: 'signature', signed: false }),
      record({ cause: 'expired', first_seen: ago(400), last_seen: ago(200) }),
    ]
    const { unmount } = render(<CIConnections />)
    expect(screen.getByTestId('ci-connections-status')).not.toHaveTextContent('refused')
    unmount()
    trust = [gitlab({ enabled: false }), gitlab({ id: 'c2', issuer: 'https://ci.example.org' })]
    records = [record()]
    render(<CIConnections />)
    expect(screen.getByTestId('ci-connections-status')).not.toHaveTextContent('refused')
  })

  it('shows the audience of the connection, not the default, with Copy', async () => {
    trust = [gitlab({ audience: 'https://scan.example.com/own' })]
    render(<CIConnections />)
    const row = screen.getByTestId('ci-unverified-row')
    expect(row).toHaveTextContent('Wrong audience')
    expect(row).toHaveTextContent('https://scan.example.com/own')
    expect(row).not.toHaveTextContent('openctem:tenant:t-123')
    expect(row).toHaveTextContent(/120 times since .*, last/)
    await userEvent.click(within(row).getByRole('button', { name: /copy/i }))
    expect(copy).toHaveBeenCalledWith('https://scan.example.com/own')
  })

  it('names every connection of the address with its own audience', () => {
    trust = [
      gitlab(),
      gitlab({ id: 'c2', name: 'GitLab beta', audience: 'https://scan.example.com/own' }),
    ]
    render(<CIConnections />)
    const row = screen.getByTestId('ci-unverified-row')
    expect(row).toHaveTextContent('GitLab acme')
    expect(row).toHaveTextContent('GitLab beta')
    expect(within(row).getAllByRole('button', { name: /copy/i })).toHaveLength(2)
  })

  it('offers no audience when no connection uses the address any more', () => {
    trust = [gitlab({ issuer: 'https://ci.example.org' })]
    render(<CIConnections />)
    const row = screen.getByTestId('ci-unverified-row')
    expect(row).toHaveTextContent('Wrong audience')
    expect(within(row).queryByRole('button', { name: /copy/i })).not.toBeInTheDocument()
  })

  it("shows the reason in the connection's panel instead of a clean bill", () => {
    window.history.replaceState({}, '', '/ci-cd?tab=connections&connection=c1')
    render(<CIConnections />)
    const sheet = screen.getByRole('dialog')
    expect(within(sheet).getByTestId('ci-sheet-health')).toHaveTextContent(/120 jobs refused since/)
    expect(sheet).not.toHaveTextContent('No job of this connection was refused recently')
    expect(within(sheet).getByTestId('ci-unverified-row')).toHaveTextContent('Wrong audience')
  })

  it('answers "see why" with the reason', () => {
    window.history.replaceState({}, '', '/ci-cd?tab=connections&refused=1')
    render(<CIConnections />)
    expect(within(screen.getByRole('dialog')).getByTestId('ci-unverified-row')).toHaveTextContent(
      'Wrong audience'
    )
  })

  it('tells it above the pipelines, and stops once a job is accepted', () => {
    const { unmount } = render(<CIRefusalNotice canWrite />)
    expect(screen.getByTestId('ci-refusal-notice')).toHaveTextContent(/120 jobs refused since/)
    unmount()
    trust = [gitlab({ last_used_at: ago(0) })]
    const { container } = render(<CIRefusalNotice canWrite />)
    expect(container).toBeEmptyDOMElement()
  })

  it('asks for nothing and shows nothing to a member who may only read', () => {
    perms = ['scans:ci:read']
    render(<CIConnections />)
    expect(asked).toHaveBeenCalled()
    expect(asked).not.toHaveBeenCalledWith(true)
    expect(screen.queryByTestId('ci-unverified-row')).not.toBeInTheDocument()
    expect(screen.getByTestId('ci-connections-status')).not.toHaveTextContent('refused')
  })

  it.each(['rules', 'tokens'])('is not green when the refusals did not load (%s)', async (list) => {
    trust = [gitlab({ last_used_at: ago(0) })]
    records = []
    failed = [list]
    window.history.replaceState({}, '', '/ci-cd?tab=connections&connection=c1')
    render(<CIConnections />)
    const status = screen.getByTestId('ci-connections-status')
    expect(status).toHaveTextContent('Refused jobs could not be checked.')
    expect(status.querySelector('.text-success')).toBeNull()
    const health = screen.getByTestId('ci-sheet-health')
    expect(health).toHaveTextContent('Refused jobs could not be checked.')
    expect(health).not.toHaveTextContent('Healthy')
    expect(screen.queryByText('No job of this connection was refused recently.')).toBeNull()
    expect(status.querySelectorAll('button')).toHaveLength(1)
    status.querySelector('button')!.click()
    expect(again).toHaveBeenCalledTimes(2)
  })

  it('says nothing about loading to a member who may only read', () => {
    perms = ['scans:ci:read']
    failed = ['rules', 'tokens']
    render(<CIConnections />)
    expect(screen.getByTestId('ci-connections-status')).not.toHaveTextContent('could not be')
  })

  it('shows the project and the audience of the last refused token as plain text', () => {
    records = [
      record({
        token_audience: '<a href="https://evil.example.com">x</a>',
        token_repository: 'https://evil.example.com/acme',
      }),
    ]
    render(<CIConnections />)
    const token = screen.getByTestId('ci-refused-token')
    expect(token).toHaveTextContent('Last refused project')
    expect(token).toHaveTextContent('<a href="https://evil.example.com">x</a>')
    expect(token.querySelector('a')).toBeNull()
  })

  it('shows the audience of a token only where the audience is the reason', () => {
    records = [record({ cause: 'expired', token_audience: 'aud-1', token_repository: 'acme/api' })]
    render(<CIConnections />)
    const token = screen.getByTestId('ci-refused-token')
    expect(token).toHaveTextContent('acme/api')
    expect(token).not.toHaveTextContent('aud-1')
  })
})
