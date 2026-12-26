import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { CINewRepositories } from '../components/ci-new-repositories'
import { newRepositoriesURL } from '../api/use-ci'

let state: { data?: unknown; error?: unknown; isLoading?: boolean } = {}
const mockDecide = vi.fn()

vi.mock('../api/use-ci', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/use-ci')>()),
  useNewRepositories: () => ({ ...state, mutate: vi.fn() }),
  useDecideNewRepositories: () => ({ trigger: mockDecide, isMutating: false }),
}))

vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: { id: 't-123', slug: 'acme', role: 'owner' } }),
}))

const config = {
  id: 'c1',
  name: 'GitLab all',
  provider: 'gitlab',
  rules: { all_repositories: true },
}
const now = new Date().toISOString()
const listed = {
  all_repositories: true,
  new_repositories: 'hold',
  pending: [
    {
      group: 'platform',
      full: true,
      projects: [
        {
          name: 'platform/team-a/sub-b/very-long-project-name',
          count: 4,
          first_seen: now,
          last_seen: now,
        },
      ],
    },
  ],
  blocked: [{ kind: 'group', name: 'spam' }],
  approved_groups: ['acme'],
  approved_projects: ['other/api'],
}

describe('CINewRepositories', () => {
  beforeEach(() => {
    mockDecide.mockReset()
    mockDecide.mockResolvedValue(listed)
    state = { data: listed }
  })

  it('says at Block that another connection may still let it in, only when there is one', async () => {
    const user = userEvent.setup()
    const text = /Another connection that accepts it still lets it in/
    const first = render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    await user.click(screen.getByRole('button', { name: 'Block' }))
    expect(screen.queryByText(text)).toBeNull()
    first.unmount()
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} otherConnections />)
    await user.click(screen.getByRole('button', { name: 'Block' }))
    expect(screen.getByText(text)).toBeInTheDocument()
  })

  it('escapes the configuration id in the URL', () => {
    expect(newRepositoriesURL('a/b')).toBe('/api/v1/ci/trust-configs/a%2Fb/new-repositories')
  })

  it('says under which path a renamed blocked project runs now', () => {
    state = {
      data: {
        ...listed,
        blocked: [
          { kind: 'project', name: 'shop/demo', seen_as: 'shop/demo-2' },
          { kind: 'group', name: 'spam' },
        ],
      },
    }
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    const list = screen.getByTestId('ci-new-repos-blocked')
    expect(list).toHaveTextContent('shop/demo')
    expect(list).toHaveTextContent('Now shop/demo-2, still blocked')
    expect(list.textContent?.match(/still blocked/g)).toHaveLength(1)
  })

  it('lists pending projects by group, blocked items and the approved ones', () => {
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    const group = screen.getByTestId('ci-new-repos-group')
    expect(group).toHaveTextContent('platform')
    expect(group).toHaveTextContent('Full: newer projects not listed')
    const project = within(group).getByTestId('ci-new-repos-project')
    expect(project).toHaveTextContent('4 jobs')
    const name = within(project).getByTitle('platform/team-a/sub-b/very-long-project-name')
    expect(name).toHaveClass('break-all')
    expect(screen.getByTestId('ci-new-repos-blocked')).toHaveTextContent('Group spam')
    expect(screen.getByTestId('ci-new-repos-approved')).toHaveTextContent('acme, other/api')
  })

  it('says why a project waits although new ones are accepted', () => {
    const [group] = listed.pending
    state = { data: { ...listed, new_repositories: 'accept', pending: [group] } }
    const { rerender } = render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    const reason = 'Waits for you: as many projects as allowed were accepted automatically'
    expect(screen.queryByText(reason)).not.toBeInTheDocument()
    state = {
      data: {
        ...listed,
        new_repositories: 'accept',
        pending: [{ ...group, full: false, accepted_full: true }],
      },
    }
    rerender(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    expect(within(screen.getByTestId('ci-new-repos-group')).getByText(reason)).toBeInTheDocument()
  })

  it('asks before approving one project, with its full path and refused jobs', async () => {
    const changed = vi.fn()
    render(<CINewRepositories config={config} canWrite onChanged={changed} />)
    const project = screen.getByTestId('ci-new-repos-project')
    await userEvent.click(within(project).getByRole('button', { name: 'Approve' }))
    expect(mockDecide).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Approve this project?')
    const name = within(dialog).getByTestId('ci-new-repos-confirm-name')
    expect(name).toHaveTextContent('platform/team-a/sub-b/very-long-project-name')
    expect(name).toHaveClass('break-all')
    expect(dialog).toHaveTextContent('4 jobs were refused so far')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() =>
      expect(mockDecide).toHaveBeenCalledWith({
        decision: 'approve',
        items: [{ kind: 'project', name: 'platform/team-a/sub-b/very-long-project-name' }],
      })
    )
    expect(changed).toHaveBeenCalled()
  })

  it('asks before approving a whole group, with the takeover warning', async () => {
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    await userEvent.click(screen.getByRole('button', { name: 'Approve group' }))
    expect(mockDecide).not.toHaveBeenCalled()
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByTestId('ci-new-repos-confirm-name')).toHaveTextContent('platform')
    expect(dialog).toHaveTextContent('someone else takes its name')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve group' }))
    await waitFor(() =>
      expect(mockDecide).toHaveBeenCalledWith({
        decision: 'approve',
        items: [{ kind: 'group', name: 'platform' }],
      })
    )
  })

  it('cancelling the project confirmation decides nothing', async () => {
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    const project = screen.getByTestId('ci-new-repos-project')
    await userEvent.click(within(project).getByRole('button', { name: 'Approve' }))
    const dialog = await screen.findByRole('alertdialog')
    await userEvent.click(within(dialog).getByRole('button', { name: /cancel/i }))
    expect(mockDecide).not.toHaveBeenCalled()
  })

  it('shows a failed load as an error, not as "nothing waiting"', () => {
    state = { error: new Error('boom') }
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    expect(screen.queryByTestId('ci-new-repos-none')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /try again|retry/i })).toBeInTheDocument()
  })

  it('says when nothing is waiting', () => {
    state = { data: { all_repositories: true, new_repositories: 'hold', pending: [], blocked: [] } }
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    expect(screen.getByTestId('ci-new-repos-none')).toHaveTextContent(
      'No project is waiting for approval'
    )
  })

  it('lists projects accepted automatically with a Block button (the default)', async () => {
    state = {
      data: {
        all_repositories: true,
        new_repositories: 'accept',
        pending: [],
        accepted: [
          { name: 'alice/tool', group: 'alice', count: 2, first_seen: now, last_seen: now },
        ],
        blocked: [],
      },
    }
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    expect(screen.getByTestId('ci-new-repos')).toHaveTextContent('accepted automatically')
    expect(screen.queryByTestId('ci-new-repos-none')).not.toBeInTheDocument()
    const row = screen.getByTestId('ci-new-repos-accepted-project')
    expect(row).toHaveTextContent('alice/tool')
    expect(row).toHaveTextContent('2 jobs')
    await userEvent.click(within(row).getByRole('button', { name: 'Block' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('leaves your scope')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Block' }))
    await waitFor(() =>
      expect(mockDecide).toHaveBeenCalledWith({
        decision: 'block',
        items: [{ kind: 'project', name: 'alice/tool' }],
      })
    )
  })

  it('says when no new project has run yet under accept', () => {
    state = {
      data: { all_repositories: true, new_repositories: 'accept', pending: [], blocked: [] },
    }
    render(<CINewRepositories config={config} canWrite onChanged={vi.fn()} />)
    expect(screen.getByTestId('ci-new-repos-none')).toHaveTextContent(
      'No new project has sent a job yet'
    )
  })

  it('disables decisions for someone without CI write', () => {
    render(<CINewRepositories config={config} canWrite={false} onChanged={vi.fn()} />)
    const project = screen.getByTestId('ci-new-repos-project')
    const approve = within(project).getByRole('button', { name: 'Approve' })
    expect(approve).toBeDisabled()
  })

  it('opens the approval a refusal fix asks for, and decides only on confirm', async () => {
    render(
      <CINewRepositories
        config={config}
        canWrite
        onChanged={vi.fn()}
        ask={{
          decision: 'approve',
          kind: 'project',
          name: 'platform/team-a/sub-b/very-long-project-name',
        }}
      />
    )
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('Approve this project?')
    expect(dialog).toHaveTextContent('4 jobs were refused so far')
    expect(mockDecide).not.toHaveBeenCalled()
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() =>
      expect(mockDecide).toHaveBeenCalledWith({
        decision: 'approve',
        items: [{ kind: 'project', name: 'platform/team-a/sub-b/very-long-project-name' }],
      })
    )
  })
})
