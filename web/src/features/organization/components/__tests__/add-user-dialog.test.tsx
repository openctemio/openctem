import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'
import { useRoles } from '@/features/access-control/api/use-roles'
import { createTenantUser } from '../../api/use-members'
import { AddUserDialog } from '../add-user-dialog'
import { RoleChecklist } from '../role-checklist'

vi.mock('@/features/access-control/api/use-roles', () => ({ useRoles: vi.fn() }))
vi.mock('../../api/use-members', () => ({ createTenantUser: vi.fn() }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))

const role = (id: string, name: string, is_system = true, slug = id) => ({
  id,
  name,
  slug,
  description: '',
  is_system,
  permission_count: 3,
  hierarchy_level: 0,
  has_full_data_access: false,
  permissions: [],
  created_at: '',
  updated_at: '',
})

const ROLES = [
  role('r-owner', 'Owner', true, 'owner'),
  role('r1', 'Analyst'),
  role('r2', 'Auditor', false),
]

const mockCreate = vi.mocked(createTenantUser)

// Radix Checkbox measures itself inside a <form>; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

async function fillForm() {
  const user = userEvent.setup()
  await user.type(screen.getByLabelText('Name'), 'Bob Builder')
  await user.type(screen.getByLabelText('Email'), 'bob@co.com')
  await user.click(screen.getByRole('checkbox', { name: 'Analyst' }))
  await user.click(screen.getByRole('button', { name: /^add user$/i }))
}

describe('AddUserDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(useRoles).mockReturnValue({
      roles: ROLES,
      isLoading: false,
    } as unknown as ReturnType<typeof useRoles>)
  })

  it('creates the user and shows the one-time setup link once', async () => {
    mockCreate.mockResolvedValue({
      user: { id: 'u1', email: 'bob@co.com', name: 'Bob Builder' },
      membership_id: 'm1',
      role: 'member',
      email_sent: false,
      setup_token: 'tok-xyz',
      setup_expires_at: '2026-10-08T10:00:00Z',
    })
    const onCreated = vi.fn()
    render(<AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} onCreated={onCreated} />)

    // Owner is not grantable here.
    expect(screen.queryByRole('checkbox', { name: 'Owner' })).toBeNull()
    await fillForm()

    await waitFor(() =>
      expect(mockCreate).toHaveBeenCalledWith('acme', {
        email: 'bob@co.com',
        name: 'Bob Builder',
        role_ids: ['r1'],
      })
    )
    expect(await screen.findByTestId('setup-link')).toHaveTextContent('/set-password#token=tok-xyz')
    expect(onCreated).toHaveBeenCalled()
  })

  it('says the email was sent when no token comes back', async () => {
    mockCreate.mockResolvedValue({
      user: { id: 'u1', email: 'bob@co.com', name: 'Bob Builder' },
      membership_id: 'm1',
      role: 'member',
      email_sent: true,
    })
    render(<AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} />)
    await fillForm()
    expect(await screen.findByText('Setup email sent')).toBeInTheDocument()
    expect(screen.queryByTestId('setup-link')).toBeNull()
  })

  it('shows the server message inline on 409', async () => {
    mockCreate.mockRejectedValue(
      new ApiClientError(
        'an account with this email already exists — invite them instead',
        'CONFLICT',
        409
      )
    )
    render(<AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} />)
    await fillForm()
    expect(
      await screen.findByText('an account with this email already exists — invite them instead')
    ).toBeInTheDocument()
  })

  it('offers Invite instead when the domain is not verified', async () => {
    mockCreate.mockRejectedValue(
      new ApiClientError('raw server text', 'DIRECT_ADD_NEEDS_VERIFIED_DOMAIN', 400)
    )
    const onInviteInstead = vi.fn()
    const onOpenChange = vi.fn()
    render(
      <AddUserDialog
        tenantSlug="acme"
        open
        onOpenChange={onOpenChange}
        onInviteInstead={onInviteInstead}
      />
    )
    await fillForm()
    expect(
      await screen.findByText(
        'You can add people directly only on a verified domain. Invite them instead.'
      )
    ).toBeInTheDocument()
    expect(screen.queryByText('raw server text')).toBeNull()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Invite instead' }))
    // UX-355: what was typed goes to the invite form.
    expect(onInviteInstead).toHaveBeenCalledWith({ email: 'bob@co.com', name: 'Bob Builder' })
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  // UX-400: after the refusal the way forward is the primary button.
  it('makes Invite instead the primary button after the refusal, and Add user again for a new address', async () => {
    mockCreate.mockRejectedValue(
      new ApiClientError('raw server text', 'EXTERNAL_NEEDS_INVITATION', 403)
    )
    render(
      <AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} onInviteInstead={vi.fn()} />
    )
    const add = () => screen.getByRole('button', { name: /^add user$/i })
    expect(add()).toHaveAttribute('data-variant', 'default')
    await fillForm()
    const invite = await screen.findByRole('button', { name: 'Invite instead' })
    expect(invite).toHaveAttribute('data-variant', 'default')
    expect(add()).toHaveAttribute('data-variant', 'outline')
    // Last in the footer: on top of the stacked phone footer.
    const footer = invite.closest('[data-slot="dialog-footer"]')!
    const buttons = Array.from(footer.querySelectorAll('button'))
    expect(buttons[buttons.length - 1]).toBe(invite)

    // A new address: the refusal no longer applies.
    await userEvent.setup().type(screen.getByLabelText('Email'), 'x')
    expect(screen.queryByRole('button', { name: 'Invite instead' })).toBeNull()
    expect(add()).toHaveAttribute('data-variant', 'default')
  })

  // UX-355 (reopened): every refusal that means "invite this person" gets
  // the console's sentence and Invite instead, not only the unverified domain.
  it.each([
    [
      'an address outside the organization',
      new ApiClientError(
        'people outside your organization join by accepting an invitation; invite them instead',
        'EXTERNAL_NEEDS_INVITATION',
        400
      ),
      'This address is outside your organization. People outside it join by accepting an invitation.',
    ],
    [
      'an email that already has an account',
      new ApiClientError(
        'An account with this email already exists. Invite them instead.',
        'CONFLICT',
        409,
        { reason: 'account_exists' }
      ),
      'This email already has an account. Invite them to join instead.',
    ],
  ])(
    'offers Invite instead for %s and carries what was typed',
    async (_name, refusal, sentence) => {
      mockCreate.mockRejectedValue(refusal)
      const onInviteInstead = vi.fn()
      const onOpenChange = vi.fn()
      render(
        <AddUserDialog
          tenantSlug="acme"
          open
          onOpenChange={onOpenChange}
          onInviteInstead={onInviteInstead}
        />
      )
      await fillForm()
      expect(await screen.findByText(sentence)).toBeInTheDocument()
      expect(screen.queryByText(refusal.message)).toBeNull()
      await userEvent.setup().click(screen.getByRole('button', { name: 'Invite instead' }))
      expect(onInviteInstead).toHaveBeenCalledWith({ email: 'bob@co.com', name: 'Bob Builder' })
      expect(onOpenChange).toHaveBeenCalledWith(false)
    }
  )

  it('does not offer Invite instead for a refusal an invitation would not fix', async () => {
    mockCreate.mockRejectedValue(
      new ApiClientError(
        'This email domain is not allowed for this organization.',
        'BAD_REQUEST',
        400
      )
    )
    render(
      <AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} onInviteInstead={vi.fn()} />
    )
    await fillForm()
    expect(
      await screen.findByText('This email domain is not allowed for this organization.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Invite instead' })).toBeNull()
  })

  it('requires at least one role', async () => {
    const user = userEvent.setup()
    render(<AddUserDialog tenantSlug="acme" open onOpenChange={vi.fn()} />)
    await user.type(screen.getByLabelText('Name'), 'Bob')
    await user.type(screen.getByLabelText('Email'), 'bob@co.com')
    await user.click(screen.getByRole('button', { name: /^add user$/i }))
    expect(await screen.findByText('Select at least one role.')).toBeInTheDocument()
    expect(mockCreate).not.toHaveBeenCalled()
  })
})

describe('RoleChecklist', () => {
  it('stops further selection at the maximum', () => {
    render(<RoleChecklist roles={ROLES} selected={['r1']} onChange={vi.fn()} max={1} />)
    expect(screen.getByRole('checkbox', { name: 'Analyst' })).not.toBeDisabled()
    expect(screen.getByRole('checkbox', { name: 'Auditor' })).toBeDisabled()
  })

  it('toggles a role', async () => {
    const onChange = vi.fn()
    render(<RoleChecklist roles={ROLES} selected={['r1']} onChange={onChange} />)
    await userEvent.setup().click(screen.getByRole('checkbox', { name: 'Auditor' }))
    expect(onChange).toHaveBeenCalledWith(['r1', 'r2'])
  })
})
