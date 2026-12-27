import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { ItemsViz } from '../grid-viz'
import { Delta } from '@/components/ui/delta'

/**
 * Layout contract of the "Fix next" rows. jsdom has no layout, so the
 * contract is read from the structure: what gives way and what never does.
 * The widths (a card of 400 and of 560 px) are measured in the browser.
 */
const row = {
  id: 'f1',
  title: 'Fortinet FortiOS SSL-VPN out-of-bounds write allows remote code execution',
  asset: 'https://legacy.example.internal.example.com/a/very/long/path/that/keeps/going',
  priority: 'P0',
  kev: true,
  epss: 0.87,
  due_at: '2020-01-01T00:00:00Z',
  href: '/findings/f1',
}

function renderRow() {
  render(<ItemsViz result={{ shape: 'items', rows: [row] }} />)
  return screen.getByText(row.title)
}

describe('ItemsViz rows keep the title', () => {
  it('the title is never hidden and may take the whole line', () => {
    const title = renderRow()
    expect(title.className).not.toMatch(/\bhidden\b/)
    expect(title.className).toMatch(/min-w-0/)
    expect(title.className).toMatch(/flex-1/)
  })

  it('the row is two lines in a narrow card and one line in a wide card (card width, not window width)', () => {
    const title = renderRow()
    const rowEl = title.closest('[data-testid="items-row"]')!
    expect(rowEl.className).toMatch(/flex-col/)
    expect(rowEl.className).toMatch(/@xl:flex-row/)
    expect(rowEl.className).not.toMatch(/(^|\s)sm:/)
    expect(screen.getByRole('list').parentElement!.className).toMatch(/@container/)
  })

  it('host, EPSS bar and due text come after the title and give way first', () => {
    const title = renderRow()
    const host = screen.getByText(row.asset)
    expect(host.className).not.toMatch(/\bhidden\b/)
    expect(host.className).toMatch(/truncate/)
    expect(title.compareDocumentPosition(host) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const bar = screen.getByRole('img', { name: 'EPSS 87%' })
    expect(bar.className).toMatch(/hidden/)
    // Room on the second line of a card of 448 px and more; one line needs 768 px.
    expect(bar.className).toMatch(/@md:inline-flex @xl:hidden @3xl:inline-flex/)
  })
})

describe('Delta keeps value and unit together', () => {
  it('the change never breaks inside, the comparison may wrap as one text', () => {
    render(<Delta delta={-36} text="-36 hr" tone="better" against="vs 12 days previous period" />)
    const value = screen.getByText('-36 hr')
    expect(value.className).toMatch(/whitespace-nowrap/)
    expect(value.className).toMatch(/shrink-0/)
    const against = screen.getByText('vs 12 days previous period')
    expect(against.className).not.toMatch(/whitespace-nowrap/)
  })
})
