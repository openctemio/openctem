/**
 * Titles and descriptions whose length comes from data are clamped (UI review
 * class U06): a 300-character record name ran 4 to 8 lines in a sheet or page
 * header, and a long description 13 to 60 lines, pushing every number and tab
 * off the first screen. The header pieces clamp the title to two lines and a
 * text description to three, keep the whole text as the hover title, and
 * offer "Show more" outside the heading.
 */
import * as React from 'react'
import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { DetailHeader, DetailSheet } from '../detail-sheet-layout'
import { DetailSheetHeader } from '../detail-sheet'
import { DetailPageHeader } from '../detail/detail-page-header'
import { PageHeader } from '../page-header'
import { ClampedText } from '../clamped-text'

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

const LONG_TITLE = `${'Payments platform database primary '.repeat(9)}end`.slice(0, 300)
const LONG_TEXT = 'A description that a person typed into the record. '.repeat(40).trim()

/**
 * `line-clamp-N` only cuts a block that keeps `display: -webkit-box` and
 * `overflow: hidden`. A class next to it that sets display, overflow or
 * no-wrap (flex, block, truncate, whitespace-nowrap) silently brings back
 * the whole text, and jsdom has no stylesheet to show it, so the classes the
 * heading ends with are checked instead.
 */
const CLAMP_BREAKERS =
  /^(?:max-sm:|sm:|md:)?(?:flex|inline-flex|grid|inline-grid|block|inline|inline-block|contents|table|hidden|truncate|whitespace-nowrap|text-ellipsis|overflow-(?:visible|auto|scroll|clip)|line-clamp-none)$/

function expectClampClasses(el: HTMLElement, lines: number) {
  const classes = el.className.split(/\s+/).filter(Boolean)
  expect(classes).toContain(`line-clamp-${lines}`)
  expect(classes.filter((c) => /^line-clamp-/.test(c))).toEqual([`line-clamp-${lines}`])
  expect(classes.filter((c) => CLAMP_BREAKERS.test(c))).toEqual([])
}

function expectClampedHeading(heading: HTMLElement, lines: number, full: string) {
  expectClampClasses(heading, lines)
  expect(heading).toHaveAttribute('title', full)
  const toggle = screen.getByRole('button', { name: 'Show more' })
  // The button is never inside the heading: its words are not the title's name.
  expect(heading).not.toContainElement(toggle)
  fireEvent.click(toggle)
  expect(heading.className).not.toContain('line-clamp')
  expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true')
}

describe('titles and descriptions are clamped', () => {
  it('sheet header (DetailHeader): a 300-character title shows two lines', () => {
    expect(LONG_TITLE).toHaveLength(300)
    render(
      <DetailSheet
        open
        onOpenChange={() => {}}
        header={<DetailHeader title={LONG_TITLE} onClose={() => {}} />}
      >
        <p>Body</p>
      </DetailSheet>
    )
    const heading = document.querySelector('[data-slot="sheet-title"]') as HTMLElement
    expectClampedHeading(heading, 2, LONG_TITLE)
  })

  it('sheet header (DetailSheetHeader): a 300-character title shows two lines', () => {
    render(<DetailSheetHeader title={LONG_TITLE} />)
    expectClampedHeading(screen.getByRole('heading', { level: 2 }), 2, LONG_TITLE)
  })

  it('record page header: a 300-character title shows two lines', () => {
    render(<DetailPageHeader title={LONG_TITLE} parent={{ href: '/assets', label: 'Assets' }} />)
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  it('page header: a record name as the title shows two lines', () => {
    render(<PageHeader title={LONG_TITLE} />)
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  // The asset group page: a record name as the title with edit and menu
  // actions beside it, the description as a node.
  it('page header with actions: the title still shows two lines', () => {
    render(
      <PageHeader title={LONG_TITLE} description={<span>chips</span>}>
        <button type="button">Edit</button>
        <button type="button">More</button>
      </PageHeader>
    )
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  it('page header with a title action: the title shows two lines', () => {
    render(
      <PageHeader title={LONG_TITLE} titleAction={<button type="button">Switch</button>}>
        <button type="button">Edit</button>
      </PageHeader>
    )
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  it('page header with a view switcher: the title shows two lines', () => {
    render(
      <PageHeader title={LONG_TITLE} viewSwitcher={<button type="button">Grid</button>}>
        <button type="button">Add</button>
      </PageHeader>
    )
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  it('record page header with actions: the title shows two lines', () => {
    render(
      <DetailPageHeader
        title={LONG_TITLE}
        parent={{ href: '/assets', label: 'Assets' }}
        chips={<span>chip</span>}
        primary={<button type="button">Retest</button>}
      />
    )
    expectClampedHeading(screen.getByRole('heading', { level: 1 }), 2, LONG_TITLE)
  })

  it('page header: a long text description shows three lines', () => {
    render(<PageHeader title="Cycle" description={LONG_TEXT} />)
    const text = screen.getByText(LONG_TEXT)
    expectClampedHeading(text, 3, LONG_TEXT)
  })

  it('short titles and descriptions get no button', () => {
    render(
      <>
        <PageHeader title="Assets" description="Everything you own." />
        <DetailSheetHeader title="dmz-scanner-01" />
      </>
    )
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull()
    expect(screen.getByText('Everything you own.')).not.toHaveAttribute('title')
  })

  it('a card title inside a control clamps without a button of its own', () => {
    render(
      <button type="button">
        <ClampedText lines={2} expandable={false}>
          {LONG_TEXT}
        </ClampedText>
      </button>
    )
    const text = screen.getByText(LONG_TEXT)
    expect(text.className).toContain('line-clamp-2')
    expect(text).toHaveAttribute('title', LONG_TEXT)
    expect(screen.getAllByRole('button')).toHaveLength(1)
  })

  it('a node child keeps its markup and takes its words from text', () => {
    render(
      <ClampedText lines={2} text={LONG_TEXT}>
        <b>{LONG_TEXT}</b>
      </ClampedText>
    )
    const line = document.querySelector('[data-slot="clamped-text"] > span') as HTMLElement
    expect(line.querySelector('b')).not.toBeNull()
    expect(line).toHaveAttribute('title', LONG_TEXT)
  })

  it('keeps line breaks when asked to', () => {
    render(<ClampedText keepLines>{'first line\nsecond line'}</ClampedText>)
    const line = document.querySelector('[data-slot="clamped-text"] > span') as HTMLElement
    expect(line.className).toContain('whitespace-pre-line')
    expect(line.textContent).toBe('first line\nsecond line')
  })
})
