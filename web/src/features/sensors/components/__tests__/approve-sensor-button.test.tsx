import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const perms = { pair: true }
vi.mock('@/lib/permissions', async (orig) => {
  const actual = await orig<typeof import('@/lib/permissions')>()
  return { ...actual, useHasPermission: () => perms.pair }
})

import { ApproveSensorButton } from '../add-sensor-dialog'

describe('ApproveSensorButton', () => {
  it('links to the approve page for users who can pair', () => {
    perms.pair = true
    render(<ApproveSensorButton />)
    const link = screen.getByRole('link', { name: /approve a sensor/i })
    expect(link.getAttribute('href')).toBe('/activate')
  })

  it('is hidden without sensors:pair', () => {
    perms.pair = false
    render(<ApproveSensorButton />)
    expect(screen.queryByRole('link')).toBeNull()
  })

  // At 390 px the button stays in the header as an icon; its name stays.
  it('keeps its name when a phone shows only the icon', () => {
    perms.pair = true
    render(<ApproveSensorButton />)
    const link = screen.getByRole('link', { name: /approve a sensor/i })
    expect(link.querySelector('span')?.className).toBe('sr-only md:not-sr-only')
  })

  it('is in view on a phone and not a second time in More', () => {
    const src = readFileSync(join(__dirname, '..', 'sensors-section.tsx'), 'utf8')
    expect(src).not.toMatch(/max-md:hidden">\s*<ApproveSensorButton/)
    expect(src).not.toContain("id: 'approve'")
  })
})
