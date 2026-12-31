import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { I18nProvider } from '@/context/i18n-provider'

import { OrganizationChooser } from '../organization-chooser'

// jsdom has no layout; the list asks to scroll its active row into view.
Element.prototype.scrollIntoView = vi.fn()

const org = (i: number, more: object = {}) => ({
  id: `t${i}`,
  slug: `org-${i}`,
  name: `Org ${i}`,
  ...more,
})

const show = (organizations: ReturnType<typeof org>[], onChange = vi.fn()) => {
  render(
    <I18nProvider locale="en">
      <OrganizationChooser
        organizations={organizations}
        value="t1"
        currentId="t1"
        onChange={onChange}
      />
    </I18nProvider>
  )
  return onChange
}

const open = () => fireEvent.click(screen.getByRole('button', { name: 'Organization' }))

describe('OrganizationChooser', () => {
  it('is only the name when there is one organization', () => {
    show([org(1)])
    expect(screen.getByText('Org 1')).toBeInTheDocument()
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
  })

  it('lists without a search field up to six, and marks the open one', () => {
    const onChange = show([org(1), org(2)])
    open()
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.getByRole('option', { name: /Org 1/ })).toHaveTextContent('Open now')
    fireEvent.click(screen.getByRole('option', { name: /Org 2/ }))
    expect(onChange).toHaveBeenCalledWith('t2')
  })

  it('shows eight of many, says how many more, and finds them by name', () => {
    show(Array.from({ length: 14 }, (_, i) => org(i + 1)))
    open()
    expect(screen.getAllByRole('option')).toHaveLength(8)
    expect(screen.getByText('6 more, type to find them')).toBeInTheDocument()
    fireEvent.change(screen.getByPlaceholderText('Search 14 organizations'), {
      target: { value: 'Org 13' },
    })
    expect(screen.getAllByRole('option')).toHaveLength(1)
    expect(screen.getByRole('option', { name: /Org 13/ })).toBeInTheDocument()
  })

  it('puts a suspended organization last and does not let it be chosen', () => {
    const onChange = show([org(1), org(2, { organization_suspended: true }), org(3)])
    open()
    const rows = screen.getAllByRole('option')
    expect(rows[2]).toHaveTextContent('Org 2')
    expect(rows[2]).toHaveTextContent('Suspended')
    fireEvent.click(rows[2])
    expect(onChange).not.toHaveBeenCalled()
  })
})
