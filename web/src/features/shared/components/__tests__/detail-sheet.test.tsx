import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { Server } from 'lucide-react'
import {
  DetailSheetHeader,
  DetailSections,
  DetailSection,
  DetailField,
  DetailFieldGrid,
  DetailStatGrid,
  DetailStat,
  DetailCallout,
} from '../detail-sheet'
import { DetailHeader, DetailSheet } from '../detail-sheet-layout'

// The phone drawer loads on demand in the app; these tests render it at once.
vi.mock('next/dynamic', async () => {
  const phone = await import('../detail-sheet-phone')
  const actual = await vi.importActual<typeof import('next/dynamic')>('next/dynamic')
  return {
    default: (loader: () => Promise<unknown>, options?: object) =>
      String(loader).includes('detail-sheet-phone')
        ? phone.PhoneDrawer
        : actual.default(loader as never, options as never),
  }
})

describe('DetailSheetHeader', () => {
  it('renders title, subtitle, status, badges and actions', () => {
    render(
      <DetailSheetHeader
        icon={Server}
        title="api.example.com"
        subtitle="Production"
        status={<span>Active</span>}
        badges={<span>Critical</span>}
        actions={<button>Copy</button>}
      />
    )
    expect(screen.getByRole('heading', { level: 2, name: 'api.example.com' })).toBeInTheDocument()
    expect(screen.getByText('Production')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getByText('Critical')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
  })

  it('draws the icon in a neutral tile — no per-type colour', () => {
    const { container } = render(<DetailSheetHeader icon={Server} title="x" />)
    const tile = container.querySelector('[data-slot="detail-sheet-icon"]')
    expect(tile).toHaveClass('bg-muted', 'text-muted-foreground')
    expect(tile?.className).not.toMatch(/bg-primary|from-|gradient/)
  })

  it('lets a long title wrap instead of overflowing', () => {
    render(<DetailSheetHeader title="a-very-long-hostname.internal.example.com" />)
    expect(screen.getByRole('heading', { level: 2 })).toHaveClass('break-words')
  })

  it('omits the icon tile and optional rows when not given', () => {
    const { container } = render(<DetailSheetHeader title="x" />)
    expect(container.querySelector('[data-slot="detail-sheet-icon"]')).toBeNull()
    expect(container.querySelectorAll('.flex-wrap')).toHaveLength(0)
  })
})

describe('DetailSection', () => {
  it('renders a heading with count and actions, then its content', () => {
    render(
      <DetailSection title="Tags" icon={Server} count={3} actions={<button>Edit tags</button>}>
        <p>body</p>
      </DetailSection>
    )
    const heading = screen.getByRole('heading', { level: 3 })
    expect(heading).toHaveTextContent('Tags')
    expect(heading).toHaveTextContent('3')
    expect(screen.getByRole('button', { name: 'Edit tags' })).toBeInTheDocument()
    expect(screen.getByText('body')).toBeInTheDocument()
  })

  it('is not a bordered card', () => {
    const { container } = render(<DetailSection title="Timeline">x</DetailSection>)
    const section = container.querySelector('section')!
    expect(section.className).not.toMatch(/\bborder\b|rounded|bg-card/)
  })

  it('renders a zero count', () => {
    render(<DetailSection title="Findings" count={0} />)
    expect(screen.getByRole('heading', { level: 3 })).toHaveTextContent('0')
  })
})

describe('DetailSection heading row at a narrow width', () => {
  // jsdom cannot measure layout, so this pins the class contract; the
  // bounding boxes at 360 and 1280 px are measured in
  // e2e/specs/08-finding-detail-header.spec.ts.
  function renderLong() {
    const { container } = render(
      <div style={{ width: 320 }}>
        <DetailSection
          title="Verification"
          icon={Server}
          actions={
            <>
              <button>Import newer results</button>
              <button>Checklist</button>
            </>
          }
        >
          x
        </DetailSection>
      </div>
    )
    return {
      row: container.querySelector('[data-slot="detail-section-head"]') as HTMLElement,
      actions: container.querySelector('[data-slot="detail-section-actions"]') as HTMLElement,
      heading: screen.getByRole('heading', { level: 3 }),
    }
  }

  it('wraps the row so the actions move below the title instead of squeezing it', () => {
    const { row, heading } = renderLong()
    expect(row.className).toMatch(/\bflex-wrap\b/)
    // The title is never a shrinking flex item that can collapse to zero width.
    expect(heading.className).not.toMatch(/\bshrink\b/)
    expect(heading.className).toMatch(/\bmax-w-full\b/)
  })

  it('keeps the actions inside the section and wraps their buttons', () => {
    const { actions } = renderLong()
    expect(actions.className).toMatch(/\bflex-wrap\b/)
    expect(actions.className).toMatch(/\bmin-w-0\b/)
    expect(actions.className).toMatch(/\bmax-w-full\b/)
    // Never a non-shrinking block that can overflow the column.
    expect(actions.className).not.toMatch(/\bshrink-0\b/)
  })

  it('end-aligns the actions with logical utilities (right in LTR, left in RTL)', () => {
    const { actions } = renderLong()
    expect(actions.className).toMatch(/\bms-auto\b/)
    expect(actions.className).not.toMatch(/\b(ml|mr)-/)
  })

  it('keeps every action label in the DOM (no icon-only collapse)', () => {
    renderLong()
    expect(screen.getByRole('button', { name: 'Import newer results' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Checklist' })).toBeInTheDocument()
  })
})

describe('DetailSection landmark', () => {
  it('is a region named by its heading', () => {
    render(<DetailSection title="Scanner content">x</DetailSection>)
    expect(screen.getByRole('region', { name: 'Scanner content' })).toBeInTheDocument()
  })
})

describe('DetailStatGrid / DetailStat', () => {
  it('renders label, tabular value, unit, caption and a meter', () => {
    render(
      <DetailStatGrid aria-label="Numbers">
        <DetailStat
          label="Jobs running"
          value={2}
          unit="/ 5"
          caption="3 slots free"
          meter={{ value: 2, max: 5, label: 'Slots in use' }}
        />
      </DetailStatGrid>
    )
    expect(screen.getByText('Jobs running').tagName).toBe('DT')
    expect(screen.getByText('2')).toHaveClass('tabular-nums')
    expect(screen.getByText('/ 5')).toBeInTheDocument()
    expect(screen.getByText('3 slots free')).toBeInTheDocument()
    expect(screen.getByRole('meter', { name: 'Slots in use' })).toHaveAttribute(
      'aria-valuenow',
      '2'
    )
  })

  it('is two per row and one row of N where its own width fits them', () => {
    const { container } = render(
      <DetailStatGrid className="max-w-sm">
        <DetailStat label="A" value={1} />
        <DetailStat label="B" value={2} />
        <DetailStat label="C" value={3} />
        {null}
      </DetailStatGrid>
    )
    // The wrapper is the query container and takes the caller's classes.
    const frame = container.firstChild as HTMLElement
    expect(frame).toHaveClass('@container', 'max-w-sm')
    const grid = container.querySelector('[data-slot="detail-stat-grid"]') as HTMLElement
    expect(grid).toHaveClass('grid-cols-2', '@min-[30rem]:grid-cols-3')
    expect(grid.className).not.toMatch(/(^|\s)sm:/)
    expect(grid.style.getPropertyValue('--detail-stat-cols')).toBe('3')
  })

  it('wraps a long caption instead of cutting it', () => {
    render(
      <DetailStatGrid>
        <DetailStat label="Hosts confirmed" value={0} caption="+1 possibly affected" />
        <DetailStat label="B" value={2} />
      </DetailStatGrid>
    )
    const caption = screen.getByText('+1 possibly affected')
    expect(caption).not.toHaveClass('truncate')
    expect(caption).toHaveClass('break-words')
  })

  it('renders nothing without stats', () => {
    const { container } = render(<DetailStatGrid>{null}</DetailStatGrid>)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('DetailCallout', () => {
  it('is a named region with a tone, the problem, the explanation and actions', () => {
    render(
      <DetailCallout
        label="Health"
        tone="warning"
        icon={Server}
        title="Templates: refresh failed"
        actions={<button>Refresh</button>}
      >
        Scans keep using the installed version.
      </DetailCallout>
    )
    const region = screen.getByRole('region', { name: 'Health' })
    expect(region).toHaveAttribute('data-tone', 'warning')
    expect(region.className).toMatch(/bg-warning\/10/)
    expect(screen.getByText('Templates: refresh failed')).toBeInTheDocument()
    expect(screen.getByText('Scans keep using the installed version.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeInTheDocument()
  })

  it('says its title once: a body that repeats it keeps only what it adds', () => {
    const { container, rerender } = render(
      <DetailCallout tone="info" title="Derived from the heartbeat">
        Derived from the heartbeat. Upgrade the sensor for the full check list.
      </DetailCallout>
    )
    const region = container.querySelector('[data-slot="detail-callout"]') as HTMLElement
    expect(region).toHaveTextContent(
      /^Derived from the heartbeatUpgrade the sensor for the full check list\.$/
    )
    rerender(
      <DetailCallout tone="warning" title="Access revoked">
        Access revoked.
      </DetailCallout>
    )
    expect(region.textContent).toBe('Access revoked')
  })
})

describe('DetailSections', () => {
  it('separates sections with a divider', () => {
    const { container } = render(
      <DetailSections>
        <DetailSection title="A" />
        <DetailSection title="B" />
      </DetailSections>
    )
    expect(container.firstChild).toHaveClass('[&>*+*]:border-t')
  })
})

describe('DetailField / DetailFieldGrid', () => {
  it('renders label/value pairs as a description list', () => {
    render(
      <DetailFieldGrid>
        <DetailField label="Owner reference">team-a</DetailField>
      </DetailFieldGrid>
    )
    const label = screen.getByText('Owner reference')
    expect(label.tagName).toBe('DT')
    expect(label).toHaveClass('text-body', 'text-muted-foreground')
    // Label and value share one size (research/244).
    expect(screen.getByText('team-a').tagName).toBe('DD')
    expect(screen.getByText('team-a')).toHaveClass('text-body')
  })

  it('is one column on phones and two from sm', () => {
    const { container } = render(<DetailFieldGrid />)
    expect(container.firstChild).toHaveClass('grid-cols-1', 'sm:grid-cols-2')
  })

  it('skips empty values', () => {
    render(
      <DetailFieldGrid>
        <DetailField label="Empty">{''}</DetailField>
        <DetailField label="Missing">{undefined}</DetailField>
        <DetailField label="Zero">{0}</DetailField>
      </DetailFieldGrid>
    )
    expect(screen.queryByText('Empty')).toBeNull()
    expect(screen.queryByText('Missing')).toBeNull()
    expect(screen.getByText('Zero')).toBeInTheDocument()
  })

  it('spans both columns when full', () => {
    render(
      <DetailField label="Description" full>
        text
      </DetailField>
    )
    expect(screen.getByText('Description').parentElement).toHaveClass('sm:col-span-2')
  })
})

describe('in a phone DetailSheet', () => {
  const desktopWidth = window.innerWidth
  beforeEach(() => {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
  })
  afterEach(() => {
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: desktopWidth })
  })

  it('a short body sits at the top of the fixed-height sheet, not centred', () => {
    render(
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title="x" onClose={() => {}} />}
        panel="jobs"
      >
        <DetailCallout tone="info" title="No jobs yet" />
      </DetailSheet>
    )
    const sheet = document.querySelector('[data-slot="detail-sheet"]') as HTMLElement
    expect(sheet).toHaveClass('h-[92svh]')
    const body = screen.getByRole('tabpanel', { name: 'jobs' })
    // A plain scrolling block: the empty state is its first child, at the top.
    for (const c of ['flex', 'grid', 'justify-center', 'items-center', 'content-center']) {
      expect(body.classList.contains(c)).toBe(false)
    }
    expect(body.firstElementChild).toHaveAttribute('data-slot', 'detail-callout')
  })
})

describe('DetailChipList', () => {
  it('keeps a long name on one line inside the chip and names it in a title', async () => {
    const { DetailChipList } = await import('../detail-sheet')
    const long = 'Payments platform external perimeter: every production hostname'
    render(<DetailChipList empty="None" label="Roles" chips={[{ key: 'a', label: long }]} />)
    const name = screen.getByText(long)
    expect(name).toHaveClass('truncate', 'min-w-0')
    expect(name).toHaveAttribute('title', long)
    expect(name.closest('li')).toHaveClass('max-w-full')
  })

  it('shows the meta muted, apart from the name', async () => {
    const { DetailChipList } = await import('../detail-sheet')
    render(
      <DetailChipList
        empty="None"
        label="Groups"
        chips={[{ key: 'a', label: 'Empty Team', meta: 'owner' }]}
      />
    )
    const meta = screen.getByText('owner')
    expect(meta).toHaveAttribute('data-slot', 'detail-chip-meta')
    expect(meta).toHaveClass('text-muted-foreground', 'text-xs')
  })

  it('bounds a long list behind "Show N more" and opens it on demand', async () => {
    const { DetailChipList, DETAIL_CHIP_LIMIT } = await import('../detail-sheet')
    const chips = Array.from({ length: DETAIL_CHIP_LIMIT + 8 }, (_, i) => ({
      key: String(i),
      label: `Group ${i}`,
    }))
    render(<DetailChipList empty="None" label="Groups" chips={chips} />)
    const list = screen.getByRole('list', { name: 'Groups' })
    expect(list.querySelectorAll('li[class*="border"]')).toHaveLength(DETAIL_CHIP_LIMIT)
    const more = screen.getByRole('button', { name: 'Show 8 more' })
    expect(more).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(more)
    expect(list.querySelectorAll('li[class*="border"]')).toHaveLength(DETAIL_CHIP_LIMIT + 8)
    expect(screen.getByRole('button', { name: 'Show fewer' })).toHaveAttribute(
      'aria-expanded',
      'true'
    )
  })

  it('never hides a single chip behind the button', async () => {
    const { DetailChipList, DETAIL_CHIP_LIMIT } = await import('../detail-sheet')
    const chips = Array.from({ length: DETAIL_CHIP_LIMIT + 1 }, (_, i) => ({
      key: String(i),
      label: `Group ${i}`,
    }))
    render(<DetailChipList empty="None" label="Groups" chips={chips} />)
    expect(screen.queryByRole('button')).toBeNull()
    expect(screen.getAllByText(/^Group /)).toHaveLength(DETAIL_CHIP_LIMIT + 1)
  })
})
