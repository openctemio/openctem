import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

let chooses = true
const notListed = vi.fn()
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useHasPermission: () => chooses,
}))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useNotListed: (on: boolean, role?: string) => {
    notListed(on, role)
    return { data: on ? { data: [], total: 2, holders: 5 } : undefined }
  },
}))

const { AIPermissionGroup } = await import('../ai-permission-group')
const { AI_PERMISSIONS } = await import('../../lib/ai-permissions')

const permissions = [...AI_PERMISSIONS, 'ai_later:do'].map((id) => ({
  id,
  name: `server ${id}`,
  description: `opens ${id}`,
  module_id: 'ai_triage',
  view_only: false,
}))

beforeEach(() => {
  vi.clearAllMocks()
  chooses = true
})

describe('the AI group of a role', () => {
  it('has three parts in plain words, and a permission it does not know is not lost', () => {
    render(<AIPermissionGroup permissions={permissions as never} held={[]} onToggle={vi.fn()} />)
    const part = (name: string) => within(screen.getByRole('group', { name }))
    expect(part('Use').getAllByRole('checkbox')).toHaveLength(3)
    expect(part('Knowledge').getAllByRole('checkbox')).toHaveLength(2)
    expect(part('Manage').getAllByRole('checkbox')).toHaveLength(5)
    expect(part('Manage').getByRole('checkbox', { name: /server ai_later:do/ })).toBeInTheDocument()
    expect(screen.queryByText(/server ai_settings/)).toBeNull()
    expect(screen.getByText(/Only owners and administrators turn AI on/)).toBeInTheDocument()
  })

  it('ticks one permission', async () => {
    const toggle = vi.fn()
    render(<AIPermissionGroup permissions={permissions as never} held={[]} onToggle={toggle} />)
    await userEvent.click(screen.getByRole('checkbox', { name: /Pause AI and lower its limits/ }))
    expect(toggle).toHaveBeenCalledWith('ai_settings:limit')
  })

  it('a role that uses AI says that the list is needed, with how many are missing', () => {
    render(
      <AIPermissionGroup
        permissions={permissions as never}
        held={['ai_triage:trigger']}
        roleId="r1"
      />
    )
    expect(screen.getByText(/2 of 5 who hold this role are not on it/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'See who' })).toHaveAttribute(
      'href',
      '/settings/ai/access?missing=r1'
    )
    expect(screen.queryByRole('checkbox')).toBeNull()
  })

  it('who does not choose who can use AI gets the sentence without a number', () => {
    chooses = false
    render(
      <AIPermissionGroup
        permissions={permissions as never}
        held={['ai_triage:trigger']}
        roleId="r1"
      />
    )
    expect(screen.getByText(/has to be on the list/)).toBeInTheDocument()
    expect(screen.queryByText(/not on it/)).toBeNull()
    expect(notListed).toHaveBeenCalledWith(false, 'r1')
  })

  it('a role that only manages AI says nothing of the list', () => {
    render(
      <AIPermissionGroup
        permissions={permissions as never}
        held={['ai_settings:read']}
        roleId="r1"
      />
    )
    expect(screen.queryByText(/has to be on the list/)).toBeNull()
  })
})
