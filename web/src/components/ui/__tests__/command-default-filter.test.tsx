import { beforeAll, describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { Command, CommandInput, CommandItem, CommandList } from '../command'

// Every picker built on Command searches the same way: each word typed must
// occur in the entry, and an entry that starts with the query comes first.
// The library's own fuzzy score matched letters scattered over an entry, so
// "Sever" ranked "Used in ransomware (KEV)" above "Severity" and Enter added
// the wrong filter.

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  }
  Element.prototype.scrollIntoView ??= () => {}
})

function list(filter?: React.ComponentProps<typeof Command>['filter']) {
  return render(
    <Command filter={filter}>
      <CommandInput placeholder="Search fields" />
      <CommandList>
        <CommandItem value="Used in ransomware (KEV) used_in_ransomware">
          Used in ransomware (KEV)
        </CommandItem>
        <CommandItem value="Asset severity override asset_severity">
          Asset severity override
        </CommandItem>
        <CommandItem value="Severity severity">Severity</CommandItem>
        <CommandItem value="Đơn vị don_vi">Đơn vị</CommandItem>
      </CommandList>
    </Command>
  )
}

describe('Command default search', () => {
  it('hides entries that only have the letters scattered, and puts the prefix match first', async () => {
    list()
    await userEvent.type(screen.getByPlaceholderText('Search fields'), 'Sever')
    const shown = screen.getAllByRole('option').map((o) => o.textContent)
    expect(shown).toEqual(['Severity', 'Asset severity override'])
    // Enter acts on the selected entry: the one that starts with the query.
    expect(screen.getByRole('option', { name: 'Severity' })).toHaveAttribute(
      'aria-selected',
      'true'
    )
  })

  it('matches Vietnamese letters typed without marks, đ included', async () => {
    list()
    await userEvent.type(screen.getByPlaceholderText('Search fields'), 'don vi')
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Đơn vị'])
  })

  it('a list may still bring its own filter', async () => {
    list(() => 1)
    await userEvent.type(screen.getByPlaceholderText('Search fields'), 'zzz')
    expect(screen.getAllByRole('option')).toHaveLength(4)
  })
})
