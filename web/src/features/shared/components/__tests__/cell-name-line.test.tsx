import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'
import { readFileSync } from 'node:fs'
import path from 'node:path'

import { CellNameLine } from '../cell-name-line'

describe('CellNameLine', () => {
  it('draws the name, its marks and the note on one line', () => {
    const { container } = render(
      <CellNameLine
        name={<span>Owner</span>}
        marks={<span>System</span>}
        note="Full access to everything"
      />
    )
    const line = container.querySelector('[data-slot="cell-name-line"]')!
    expect(line.className).toContain('flex')
    expect(line.className).toContain('whitespace-nowrap')
    expect(line.className).not.toContain('flex-col')
    expect(line.textContent).toBe('OwnerSystemFull access to everything')
  })

  it('cuts the note with its full text as the title, never the marks', () => {
    const { container } = render(
      <CellNameLine name="Owner" marks={<span>System</span>} note="Full access to everything" />
    )
    const note = container.querySelector('[data-slot="cell-name-note"]')!
    expect(note.getAttribute('title')).toBe('Full access to everything')
    expect(note.className).toContain('truncate')
    expect(note.className).toContain('min-w-0')
    // Basis 0: the note only takes the room the name leaves, so it gives
    // way before the name is cut.
    expect(note.className).toContain('flex-[1_1_0%]')
    const marks = note.previousElementSibling!
    expect(marks.className).toContain('shrink-0')
  })

  it('draws no note and no marks box when there are none', () => {
    const { container } = render(<CellNameLine name="Viewer" note={null} />)
    expect(container.querySelector('[data-slot="cell-name-note"]')).toBeNull()
    expect(container.querySelector('[data-slot="cell-name-line"]')!.children).toHaveLength(1)
  })
})

// The list cells that drew a second line under the name (Roles, Audit log,
// Scan profiles, D6 2026-12-03) keep their rows one line: no stacked cell.
describe('one-line list rows', () => {
  const root = path.resolve(__dirname, '../../../..')
  const files = [
    'app/(dashboard)/settings/roles/page.tsx',
    'app/(dashboard)/settings/audit-log/page.tsx',
    'features/scan-profiles/components/scan-profiles-section.tsx',
  ]
  it.each(files)('%s stacks nothing in a table cell', (file) => {
    const src = readFileSync(path.join(root, file), 'utf8')
    const cells = src.split(/\bcell: /).slice(1)
    for (const cell of cells) {
      const body = cell.slice(0, cell.search(/\n {4,8}\},?\n/) + 1 || 1200)
      expect(body, file).not.toMatch(/flex-col|space-y-|<p\b/)
    }
  })
})
