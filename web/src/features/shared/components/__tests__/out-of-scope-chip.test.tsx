import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { outOfScopeView, withOutOfScope } from '@/features/shared/lib/out-of-scope'
import { OutOfScopeBadge } from '../out-of-scope-badge'
import { OutOfScopeChip } from '../out-of-scope-chip'

describe('out-of-scope view', () => {
  it('hides unless the URL says only or include', () => {
    expect(outOfScopeView('')).toBe('exclude')
    expect(outOfScopeView('out_of_scope=nonsense')).toBe('exclude')
    expect(outOfScopeView('out_of_scope=only')).toBe('only')
    expect(outOfScopeView('out_of_scope=include')).toBe('include')
  })

  it('keeps the default out of the URL', () => {
    const q = new URLSearchParams('severity=high&out_of_scope=include')
    expect(withOutOfScope(q, 'exclude').toString()).toBe('severity=high')
    expect(withOutOfScope(q, 'only').toString()).toBe('severity=high&out_of_scope=only')
  })
})

describe('OutOfScopeBadge', () => {
  it('says why, and stays plain for a reason it does not know', () => {
    const { rerender } = render(<OutOfScopeBadge hidden kind="archived" />)
    expect(screen.getByLabelText('Out of scope, archived')).toBeInTheDocument()
    rerender(<OutOfScopeBadge hidden kind="retired" compact />)
    expect(screen.getByLabelText('Out of scope, retired')).toHaveTextContent(/^Retired$/)
    rerender(<OutOfScopeBadge hidden kind="something_new" compact />)
    expect(screen.getByText('Out of scope')).toBeInTheDocument()
  })

  it('says that a hidden asset was seen again, without calling it out of scope', () => {
    const { rerender } = render(<OutOfScopeBadge kind="archived_seen" />)
    expect(screen.getByText('Archived, seen again')).toBeInTheDocument()
    rerender(<OutOfScopeBadge kind="retired_seen" compact />)
    expect(screen.getByText('Retired, seen again')).toBeInTheDocument()
    expect(screen.queryByText('Out of scope')).not.toBeInTheDocument()
  })
})

describe('OutOfScopeChip', () => {
  it('says nothing while nothing is hidden or the count is unknown', () => {
    const { container, rerender } = render(<OutOfScopeChip view="exclude" onChange={() => {}} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<OutOfScopeChip view="exclude" hiddenCount={0} onChange={() => {}} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('says how many are hidden and shows them', () => {
    const onChange = vi.fn()
    render(<OutOfScopeChip view="exclude" hiddenCount={1204} onChange={onChange} />)
    expect(screen.getByText('Out of scope hidden (1,204)')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(onChange).toHaveBeenCalledWith('include')
  })

  it('says 10,000+ without reasons when the count stopped', () => {
    render(
      <OutOfScopeChip
        view="exclude"
        hiddenCount={10000}
        hiddenCapped
        reasons={{ archived: 10000 }}
        onChange={() => {}}
      />
    )
    expect(screen.getByText('Out of scope hidden (10,000+)')).toBeInTheDocument()
  })

  it('says for which reasons, once they account for every hidden row', () => {
    const chip = (reasons: Record<string, number>, hiddenCount = 119) => (
      <OutOfScopeChip
        view="exclude"
        hiddenCount={hiddenCount}
        reasons={reasons}
        onChange={() => {}}
      />
    )
    const { rerender } = render(chip({ archived: 104, retired: 15 }))
    expect(screen.getByText('Out of scope hidden: 104 archived, 15 retired')).toBeInTheDocument()
    rerender(chip({ retired: 1204, not_ours: 2 }, 1206))
    expect(screen.getByText('Out of scope hidden: 1,204 retired, 2 not ours')).toBeInTheDocument()
    // Fewer than the count (a change being applied, or a reason this console
    // does not know): the count alone, never a split that hides some.
    rerender(chip({ archived: 104 }))
    expect(screen.getByText('Out of scope hidden (119)')).toBeInTheDocument()
    rerender(chip({ archived: 104, something_new: 15 }))
    expect(screen.getByText('Out of scope hidden (119)')).toBeInTheDocument()
  })

  it('says how many matches of a search are out of scope', () => {
    const onChange = vi.fn()
    const { rerender } = render(
      <OutOfScopeChip view="exclude" hiddenCount={1} searching onChange={onChange} />
    )
    expect(screen.getByText('1 match is out of scope')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(onChange).toHaveBeenCalledWith('include')
    rerender(<OutOfScopeChip view="exclude" hiddenCount={3} searching onChange={onChange} />)
    expect(screen.getByText('3 matches are out of scope')).toBeInTheDocument()
    rerender(<OutOfScopeChip view="exclude" hiddenCount={0} searching onChange={onChange} />)
    expect(screen.queryByText(/out of scope/)).toBeNull()
  })

  it('offers the way back once shown', () => {
    const onChange = vi.fn()
    render(<OutOfScopeChip view="only" onChange={onChange} />)
    fireEvent.click(screen.getByRole('button', { name: 'Show all' }))
    fireEvent.click(screen.getByRole('button', { name: 'Hide' }))
    expect(onChange.mock.calls).toEqual([['include'], ['exclude']])
  })
})

describe('OutOfScopeBadge', () => {
  it('marks a hidden row, labels one that only must not be scanned, and is silent in scope', () => {
    const { container, rerender } = render(<OutOfScopeBadge hidden kind="archived" />)
    expect(screen.getByText('Out of scope')).toBeInTheDocument()
    rerender(<OutOfScopeBadge kind="do_not_scan" />)
    expect(screen.getByText('Do not scan')).toBeInTheDocument()
    expect(screen.queryByText('Out of scope')).toBeNull()
    rerender(<OutOfScopeBadge />)
    expect(container).toBeEmptyDOMElement()
  })
})
