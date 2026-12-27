/**
 * The header's trail folds by measured width: the fold is a list of level
 * indexes. Leaving a deep page whose trail was folded (the ticket mapping
 * editor) for a page with fewer levels (Back to Scans) must not read the old
 * page's indexes in the new page's trail: that threw while drawing the
 * header, above every page's error boundary, and replaced the whole app with
 * "Something went wrong".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const pathname = vi.hoisted(() => ({ current: '/' }))
vi.mock('next/navigation', () => ({ usePathname: () => pathname.current }))

const { BreadcrumbNav } = await import('../breadcrumb-nav')

const MAPPING = '/settings/integrations/ticketing/mappings/00000000-0000-4000-8000-000000000001'

/** jsdom has no layout: give the trail `available` px and every letter 10 px. */
function layOut(available: number) {
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(available)
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
    font: '',
    measureText: (s: string) => ({ width: s.length * 10 }),
  } as never)
}

beforeEach(() => {
  pathname.current = MAPPING
})
afterEach(() => {
  vi.restoreAllMocks()
})

describe('a folded trail and the next page', () => {
  it.each([
    ['a page with no parent level', '/scans', 'Scans'],
    ['a page with fewer levels', '/settings/integrations', 'Integrations'],
  ])('leaving it for %s draws that page', (_name, next, title) => {
    layOut(200)
    const view = render(<BreadcrumbNav />)
    expect(screen.getByTestId('breadcrumb-fold')).toBeInTheDocument()

    pathname.current = next
    view.rerender(<BreadcrumbNav />)
    expect(screen.getByText(title, { selector: '[aria-current="page"]' })).toBeInTheDocument()
  })

  it('going back to the deep page folds it again', () => {
    layOut(200)
    pathname.current = '/scans'
    const view = render(<BreadcrumbNav />)
    expect(screen.queryByTestId('breadcrumb-fold')).toBeNull()

    pathname.current = MAPPING
    view.rerender(<BreadcrumbNav />)
    expect(screen.getByTestId('breadcrumb-fold')).toBeInTheDocument()
    // Folded by width: the levels are in the menu, not in the trail.
    expect(screen.queryByText('Settings')).toBeNull()
  })

  it("the console's own trail survives the same change", () => {
    layOut(200)
    const level = (label: string) => ({ path: `/${label}`, label, hasPage: true })
    const deep = ['Organizations', 'Example organization', 'Members', 'Person'].map(level)
    const view = render(<BreadcrumbNav trail={{ homeLabel: 'Overview', levels: deep }} />)
    expect(screen.getByTestId('breadcrumb-fold')).toBeInTheDocument()
    view.rerender(
      <BreadcrumbNav trail={{ homeLabel: 'Overview', levels: [level('Organizations')] }} />
    )
    expect(screen.getByText('Organizations')).toHaveAttribute('aria-current', 'page')
  })
})

describe('the room of a parent level', () => {
  const item = (label: string) => screen.getByText(label).closest('li')!
  const trail = {
    homeLabel: 'Overview',
    levels: ['Settings', 'AI', 'Who can use AI'].map((label) => ({
      path: `/${label}`,
      label,
      hasPage: true,
    })),
  }

  it('a name shown whole takes only its own width, however short', () => {
    layOut(1000)
    render(<BreadcrumbNav trail={trail} />)
    expect(item('AI')).not.toHaveClass('min-w-8')
    expect(item('AI')).toHaveClass('min-w-0')
  })

  it('a name that may be cut keeps a few letters', () => {
    // Not measured (no layout): the trail may be wider than its room.
    render(<BreadcrumbNav trail={trail} />)
    expect(item('Settings')).toHaveClass('min-w-8')
  })
})
