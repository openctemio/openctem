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
