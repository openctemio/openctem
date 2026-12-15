import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'
import {
  RoleChecklist,
  RolePicker,
  selectableRoles,
  type RoleChecklistItem,
} from '../role-checklist'

// Only the owner may make someone an administrator (settings decision B2); the
// API refuses it from anyone else, so the picker does not offer it.

const roles: RoleChecklistItem[] = [
  {
    id: 'r-owner',
    slug: 'owner',
    name: 'Owner',
    description: '',
    is_system: true,
    permission_count: 1,
  },
  {
    id: 'r-admin',
    slug: 'admin',
    name: 'Administrator',
    description: '',
    is_system: true,
    permission_count: 1,
  },
  {
    id: 'r-member',
    slug: 'member',
    name: 'Member',
    description: '',
    is_system: true,
    permission_count: 1,
  },
  {
    id: 'r-custom',
    slug: 'admin',
    name: 'Custom admin-ish',
    description: '',
    is_system: false,
    permission_count: 1,
  },
]

describe('selectableRoles', () => {
  it('hides the owner role always and the admin role from non-owners', () => {
    expect(selectableRoles(roles).map((r) => r.id)).toEqual(['r-member', 'r-custom'])
  })

  it('offers the admin role to the owner', () => {
    expect(selectableRoles(roles, { canGrantAdmin: true }).map((r) => r.id)).toEqual([
      'r-admin',
      'r-member',
      'r-custom',
    ])
  })

  it('keeps the admin role when it is already selected', () => {
    expect(selectableRoles(roles, { keep: ['r-admin'] }).map((r) => r.id)).toContain('r-admin')
  })
})

describe('RoleChecklist', () => {
  it('does not show the administrator role to a non-owner', () => {
    render(<RoleChecklist roles={roles} selected={[]} onChange={() => {}} />)
    expect(screen.queryByLabelText('Administrator')).toBeNull()
    expect(screen.getByLabelText('Member')).toBeTruthy()
  })

  it('shows the administrator role to the owner', () => {
    render(<RoleChecklist roles={roles} selected={[]} onChange={() => {}} canGrantAdmin />)
    expect(screen.getByLabelText('Administrator')).toBeTruthy()
  })
})

// The server names the built-in roles in English. The pickers of the invite,
// add-user and manage-roles dialogs name them in the reader's language, as
// the member and role lists do; a custom role keeps its author's words.
describe('role pickers name built-in roles in the reader language', () => {
  const served: RoleChecklistItem[] = [
    {
      id: 'r-viewer',
      slug: 'viewer',
      name: 'Viewer',
      description: 'Read-only access to assigned resources',
      is_system: true,
      permission_count: 1,
    },
    {
      id: 'r-admin',
      slug: 'admin',
      name: 'Admin',
      description: 'Administrative access to most resources',
      is_system: true,
      permission_count: 1,
    },
    {
      id: 'r-custom',
      slug: 'viewer',
      name: 'Viewer of labs',
      description: 'Written by its author',
      is_system: false,
      permission_count: 1,
    },
  ]

  it('Vietnamese: name, description and the control label', () => {
    render(
      <I18nProvider locale="vi">
        <RolePicker roles={served} selected={['r-viewer']} onChange={() => {}} canGrantAdmin />
      </I18nProvider>
    )
    expect(screen.getByRole('radio', { name: 'Người xem' })).toBeInTheDocument()
    expect(screen.getByText('Chỉ được xem các tài nguyên được giao')).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'Quản trị viên' })).toBeInTheDocument()
    expect(screen.queryByText('Read-only access to assigned resources')).toBeNull()
    // A custom role is shown as written.
    expect(screen.getByText('Viewer of labs')).toBeInTheDocument()
    expect(screen.getByText('Written by its author')).toBeInTheDocument()
  })

  it('English: the administrator role has one name everywhere', () => {
    render(<RoleChecklist roles={served} selected={[]} onChange={() => {}} canGrantAdmin />)
    expect(screen.getByRole('checkbox', { name: 'Administrator' })).toBeInTheDocument()
    expect(screen.queryByRole('checkbox', { name: 'Admin' })).toBeNull()
  })
})
