/**
 * Two header actions a person may not use (Can mode="disable") stay in one
 * row. The wrapper that disables them is a full-width block, and in the
 * wrapping actions group each one took a line of its own (UX-344: a viewer saw
 * Add user and Invite user stacked on Members). The actions group makes such a
 * wrapper as wide as its button.
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { TooltipProvider } from '@/components/ui/tooltip'
import { Can } from '@/lib/permissions/can'
import { PageHeader } from '../page-header'

vi.mock('@/lib/permissions/hooks', () => ({
  usePermissions: () => ({
    permissions: [],
    can: () => false,
    canAny: () => false,
    canAll: () => false,
    isAtLeast: () => false,
    isLoading: false,
    tenantRole: 'viewer',
  }),
}))

describe('PageHeader with disabled actions', () => {
  it('sizes each disabled action to its button so they share a row', () => {
    render(
      <I18nProvider locale="en">
        <TooltipProvider>
          <PageHeader title="Members">
            <Can permission="members:write" mode="disable">
              <button>Add user</button>
            </Can>
            <Can permission="members:invite" mode="disable">
              <button>Invite user</button>
            </Can>
          </PageHeader>
        </TooltipProvider>
      </I18nProvider>
    )
    const group = document.querySelector('[data-slot="page-header-actions"]') as HTMLElement
    const wrappers = [...group.children] as HTMLElement[]
    expect(wrappers).toHaveLength(2)
    for (const wrapper of wrappers) {
      // The shape the rule below is written for.
      expect(wrapper.tagName).toBe('DIV')
      expect(wrapper).toHaveAttribute('aria-disabled', 'true')
      expect(wrapper.className).toContain('w-full')
    }
    // The group overrides that full width for its direct disabled children.
    expect(group.className).toContain('[&>div[aria-disabled=true]]:w-auto')
    expect(group.className).toContain('flex-wrap')
    expect(screen.getByText('Add user')).toBeDisabled()
    expect(screen.getByText('Invite user')).toBeDisabled()
  })
})
