import { readFileSync } from 'node:fs'
import path from 'node:path'

import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ChoiceGroup, choiceLabelsOverflow } from '../choice-group'

/**
 * Owner report (Connect Tenable.sc dialog, desktop): a long segment label was
 * drawn over the next segment and the dialog body scrolled sideways. The
 * global "centred text centres its box" rule (app/globals.css) gave the
 * muted, centred segment button auto side margins, which take a grid item's
 * stretch away: the button shrank to its one-line label and grew past its
 * column. The rule now leaves controls alone, segments fill their column, and
 * the group stacks when the widest label does not fit its share of the row.
 */

const LONG = [
  { value: 'sensor', label: 'A connector of your own (a sensor you run)' },
  { value: 'platform', label: 'This platform (no connector to install)', disabled: true },
] as const
const SHORT = [
  { value: 'light', label: 'Light' },
  { value: 'normal', label: 'Normal' },
  { value: 'thorough', label: 'Thorough' },
] as const

/** A layout for jsdom: a label is 7 px a character plus the 24 px padding; the group is `groupWidth` wide. */
function fakeLayout(groupWidth: number) {
  return vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
    this: Element
  ) {
    const label = this.getAttribute('data-label')
    const width =
      label !== null
        ? label.length * 7 + 24
        : this.getAttribute('data-slot') === 'choice-group'
          ? groupWidth
          : 0
    return new DOMRect(0, 0, width, 20)
  })
}

afterEach(() => vi.restoreAllMocks())

describe('choiceLabelsOverflow', () => {
  it('fits when the widest label is within an equal share of the row', () => {
    // (462 - 6 - 2) / 2 = 227
    expect(choiceLabelsOverflow([120, 227], 462)).toBe(false)
  })
  it('overflows when one label is wider than its share', () => {
    expect(choiceLabelsOverflow([120, 228], 462)).toBe(true)
    expect(choiceLabelsOverflow([318, 297], 462)).toBe(true)
  })
  it('never stacks before there is a width to measure', () => {
    expect(choiceLabelsOverflow([], 462)).toBe(false)
    expect(choiceLabelsOverflow([300, 300], 0)).toBe(false)
  })
})

describe('ChoiceGroup', () => {
  it('stacks the segments when a label does not fit its share of the row', () => {
    fakeLayout(462)
    render(
      <ChoiceGroup
        label="Where the connector runs"
        value="sensor"
        options={LONG}
        onValueChange={() => {}}
        data-testid="g"
      />
    )
    const group = screen.getByTestId('g')
    expect(group).toHaveAttribute('data-stacked', 'true')
    const track = screen.getByRole('radiogroup')
    expect(track.className).not.toMatch(/grid-flow-col/)
    for (const radio of screen.getAllByRole('radio')) {
      // Stacked rows never force one line: no truncate, no fixed height.
      expect(radio.className).not.toMatch(/truncate|h-control-seg/)
    }
  })

  it('keeps one row when every label fits', () => {
    fakeLayout(462)
    render(
      <ChoiceGroup
        label="Intensity"
        value="light"
        options={SHORT}
        onValueChange={() => {}}
        data-testid="g"
      />
    )
    expect(screen.getByTestId('g')).not.toHaveAttribute('data-stacked')
    expect(screen.getByRole('radiogroup').className).toMatch(/sm:grid-flow-col/)
  })

  it('makes every segment fill its column', () => {
    fakeLayout(462)
    render(<ChoiceGroup label="Intensity" value="light" options={SHORT} onValueChange={() => {}} />)
    for (const radio of screen.getAllByRole('radio')) expect(radio).toHaveClass('w-full', 'min-w-0')
  })

  it('names each option once (the measuring copies are no text)', () => {
    fakeLayout(462)
    render(<ChoiceGroup label="Where" value="sensor" options={LONG} onValueChange={() => {}} />)
    expect(screen.getAllByText('A connector of your own (a sensor you run)')).toHaveLength(1)
    expect(
      screen.getByRole('radio', { name: 'A connector of your own (a sensor you run)' })
    ).toBeInTheDocument()
  })
})

describe('the centred-text rule in app/globals.css', () => {
  it("never gives a control auto side margins (they take a grid item's stretch away)", () => {
    const css = readFileSync(path.resolve(__dirname, '../../../app/globals.css'), 'utf8')
    const at = css.indexOf('.text-muted-foreground.text-center')
    expect(at).toBeGreaterThan(-1)
    const rule = css.slice(at, css.indexOf('margin-inline: auto', at))
    for (const control of ['button', "[role='radio']", "[role='tab']", 'a,'])
      expect(rule).toContain(control)
  })
})
