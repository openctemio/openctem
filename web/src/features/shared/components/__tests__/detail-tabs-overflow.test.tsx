import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { DetailTabs } from '../detail-sheet-layout'

const TABS = ['overview', 'owners', 'timeline', 'relations', 'software', 'findings', 'details'].map(
  (v) => ({
    value: v,
    label: v[0].toUpperCase() + v.slice(1),
  })
)

// jsdom does no layout: give every label 80px and the strip 300px.
function fakeLayout(stripWidth: number) {
  vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockReturnValue(80)
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(stripWidth)
}

afterEach(() => vi.restoreAllMocks())

describe('DetailTabs overflow', () => {
  it('shows every tab when they fit', () => {
    fakeLayout(2000)
    render(<DetailTabs tabs={TABS} value="overview" onValueChange={() => {}} />)
    expect(screen.getAllByRole('tab')).toHaveLength(7)
    expect(screen.queryByRole('button', { name: /More/ })).not.toBeInTheDocument()
  })

  it('keeps every tab in the one swipe row when they do not fit, never under More', async () => {
    fakeLayout(300)
    const onChange = vi.fn()
    render(<DetailTabs tabs={TABS} value="overview" onValueChange={onChange} />)
    expect(screen.getAllByRole('tab')).toHaveLength(7)
    expect(screen.queryByRole('button', { name: /More/ })).not.toBeInTheDocument()
    expect(document.querySelector('[data-slot="tabs-more"]')).toBeNull()
    // The shared strip: it scrolls sideways inside the frame with the scroll buttons.
    const list = screen.getByRole('tablist')
    expect(list).toHaveClass('overflow-x-auto')
    expect(list.closest('[data-slot="tab-strip-frame"]')).not.toBeNull()
    await userEvent.click(screen.getByRole('tab', { name: 'Findings' }))
    expect(onChange).toHaveBeenCalledWith('findings')
  })

  it('keeps the active tab in the row', () => {
    fakeLayout(300)
    render(<DetailTabs tabs={TABS} value="findings" onValueChange={() => {}} />)
    expect(screen.getByRole('tab', { name: 'Findings' })).toHaveAttribute('data-state', 'active')
  })
})

describe('DetailTabs strip height', () => {
  it('is the shared 40px strip with stretched tabs, so a count chip never reaches the underline', () => {
    fakeLayout(2000)
    render(<DetailTabs tabs={TABS} value="overview" onValueChange={() => {}} />)
    expect(screen.getByRole('tablist')).toHaveClass('h-10', 'items-stretch', 'border-b')
  })
})
