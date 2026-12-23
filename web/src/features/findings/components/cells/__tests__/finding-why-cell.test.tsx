import axe from 'axe-core'
import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { FindingWhyCell } from '../finding-why-cell'

const REASON =
  "high severity, reachable · criticality raised to critical by business unit 'Payments'"

describe('FindingWhyCell', () => {
  it('shows the first part of the reason; the whole reason is its tooltip', () => {
    const { container } = render(<FindingWhyCell reason={REASON} />)
    const cell = container.querySelector('[data-slot="finding-why-cell"]') as HTMLElement
    expect(cell.querySelector('[data-slot="finding-why-first"]')?.textContent).toBe(
      'High severity, reachable'
    )
    expect(cell.getAttribute('title')).toBe(
      'High severity, reachable. Criticality raised to Critical by the business unit Payments.'
    )
  })

  it('a screen reader hears the whole reason once', () => {
    const { container } = render(<FindingWhyCell reason={REASON} />)
    const cell = container.querySelector('[data-slot="finding-why-cell"]') as HTMLElement
    const heard = Array.from(cell.querySelectorAll('*'))
      .filter((n) => !n.closest('[aria-hidden="true"]') && n.children.length === 0)
      .map((n) => n.textContent)
      .join(' ')
    expect(heard).toBe(
      'High severity, reachable. Criticality raised to Critical by the business unit Payments.'
    )
  })

  it("is the table's empty cell without a reason", () => {
    const { container } = render(<FindingWhyCell reason={undefined} />)
    expect(container.querySelector('[data-slot="empty-cell"]')).not.toBeNull()
    expect(container.querySelector('[data-slot="finding-why-cell"]')).toBeNull()
  })

  it('has no accessibility violations', async () => {
    const { container } = render(<FindingWhyCell reason={REASON} />)
    const res = await axe.run(container, { rules: { region: { enabled: false } } })
    expect(res.violations.map((v) => v.id)).toEqual([])
  })
})
