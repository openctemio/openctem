/** The notice of the AI group: who holds the role but is not on the list. */
import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { Permission } from '@/lib/permissions/constants'

let chooses = true
let missing = 2
const notListed = vi.fn()
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useHasPermission: () => chooses,
}))
vi.mock('@/features/ai-access/api/use-ai-access', () => ({
  useNotListed: (on: boolean, role?: string) => {
    notListed(on, role)
    return { data: on ? { data: [], total: missing, holders: 5 } : undefined }
  },
}))

const { AIPermissionGroup } = await import('../ai-permission-group')

const permission = (id: string) => ({
  id,
  name: id,
  description: '',
  module_id: 'ai_triage',
  is_active: true,
  view_only: false,
})

const show = (selected: string[], roleId?: string) =>
  render(
    <AIPermissionGroup
      module={
        {
          id: 'ai_triage',
          name: 'AI',
          description: '',
          icon: '',
          display_order: 1,
          is_active: true,
          permissions: [
            permission(Permission.AITriageTrigger),
            permission(Permission.AISettingsRead),
          ],
        } as never
      }
      selected={selected}
      onToggle={vi.fn()}
      open
      onOpenChange={vi.fn()}
      roleId={roleId}
    />
  )

const sentence = /must also be on the Who can use AI list/

beforeEach(() => {
  vi.clearAllMocks()
  chooses = true
  missing = 2
})

describe('the notice of the AI group', () => {
  it('says how many holders are not on the list, and opens exactly those', () => {
    show([Permission.AITriageTrigger], 'r1')
    expect(screen.getByText(/2 of 5 who hold this role are not on it/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'See who' })).toHaveAttribute(
      'href',
      '/settings/ai/access?missing=r1'
    )
  })

  it('has no number and no link when nobody is missing', () => {
    missing = 0
    show([Permission.AITriageTrigger], 'r1')
    expect(screen.getByText(sentence)).toBeInTheDocument()
    expect(screen.queryByText(/not on it/)).toBeNull()
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('does not ask for the number without the right to choose who can use AI', () => {
    chooses = false
    show([Permission.AITriageTrigger], 'r1')
    expect(screen.getByText(sentence)).toBeInTheDocument()
    expect(screen.queryByText(/not on it/)).toBeNull()
    expect(notListed).toHaveBeenCalledWith(false, 'r1')
  })

  it.each([
    ['a role that does not use AI', [Permission.AISettingsRead], 'r1'],
    ['a role that does not exist yet', [Permission.AITriageTrigger], undefined],
  ])('counts nobody for %s', (_, selected, roleId) => {
    show(selected, roleId)
    expect(screen.getByText(sentence)).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
    expect(notListed).not.toHaveBeenCalledWith(true, expect.anything())
  })
})
