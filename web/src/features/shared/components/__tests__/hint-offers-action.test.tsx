import { beforeEach, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { recordParentPath } from '@/components/layout/breadcrumb-routes'
import { Button } from '@/components/ui/button'
import { EmptyState } from '../empty-state'
import { ErrorState } from '../error-state'

const nav = {
  set pathname(path: string) {
    window.history.replaceState(null, '', path)
  },
}

const ID = '01a2503f-c343-7730-a980-979efc6a509f'
const notFound = Object.assign(new Error('not found'), { statusCode: 404 })

describe('EmptyState with the header action', () => {
  // A phone header shows its main action as an icon: the empty state's text
  // must not point at a label nobody sees, so it shows the labelled button
  // there, and leaves it to the header where the header has the label.
  it('shows the action only below the width where the header has the label', () => {
    render(
      <EmptyState
        title="No teams yet"
        description="Create one for each group that owns systems."
        headerIconBelow="sm"
        action={<Button>Create team</Button>}
      />
    )
    const button = screen.getByRole('button', { name: 'Create team' })
    expect(button.closest('[data-slot=empty-state-action]')).toHaveClass('sm:hidden')
  })

  it('follows a header that drops its label below md', () => {
    render(<EmptyState title="No scans" headerIconBelow="md" action={<Button>New scan</Button>} />)
    expect(
      screen.getByRole('button', { name: 'New scan' }).closest('[data-slot=empty-state-action]')
    ).toHaveClass('md:hidden')
  })

  it('shows an action of its own at every width', () => {
    render(<EmptyState title="No channels" action={<Button>Add channel</Button>} />)
    const slot = screen
      .getByRole('button', { name: 'Add channel' })
      .closest('[data-slot=empty-state-action]')
    expect(slot).not.toHaveClass('sm:hidden')
    expect(slot).not.toHaveClass('md:hidden')
  })
})

describe('EmptyState with an action the person may not take', () => {
  it('leaves no gap where the hidden action was', () => {
    const Hidden = () => null
    const { container } = render(<EmptyState title="No credentials" action={<Hidden />} />)
    expect(container.querySelector('[data-slot=empty-state-action]')).toHaveClass('empty:hidden')
  })
})

describe('the way back from a record that is not there', () => {
  it('is the nearest level above the record that has a page', () => {
    expect(recordParentPath(`/settings/integrations/import-mappings/${ID}`)).toBe(
      '/settings/integrations/import-mappings'
    )
    // The mappings folder has no page of its own: its parent is the way back.
    expect(recordParentPath(`/settings/integrations/ticketing/mappings/${ID}`)).toBe(
      '/settings/integrations/ticketing'
    )
    expect(recordParentPath(`/scans/workflows/${ID}/edit`)).toBe('/scans/workflows')
  })

  it('is nothing for a page that names no record', () => {
    expect(recordParentPath('/settings/integrations/import-mappings')).toBeUndefined()
    expect(recordParentPath('/')).toBeUndefined()
  })
})

describe('ErrorState for a record that is not there', () => {
  beforeEach(() => {
    nav.pathname = '/'
  })

  it('leads back to the level above the record when the page passes no way back', () => {
    nav.pathname = `/settings/integrations/import-mappings/${ID}`
    render(<ErrorState title="the mapping" error={notFound} />)
    const link = screen.getByRole('link', { name: /Back to/ })
    expect(link).toHaveAttribute('href', '/settings/integrations/import-mappings')
  })

  it('keeps the way back the page passes', () => {
    nav.pathname = `/remediation/tasks/${ID}`
    render(
      <ErrorState
        title="the task"
        error={notFound}
        back={{ href: '/remediation/tasks', label: 'Back to tasks' }}
      />
    )
    expect(screen.getByRole('link', { name: 'Back to tasks' })).toHaveAttribute(
      'href',
      '/remediation/tasks'
    )
  })

  it('offers no way back on a page that names no record', () => {
    nav.pathname = '/settings/integrations/import-mappings'
    render(<ErrorState title="the mappings" error={notFound} />)
    expect(screen.queryByRole('link')).toBeNull()
  })
})
