/** Pickers and labels need the names of the units and must not wait for their figures. */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { renderHook } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

const asked: (string | null)[] = []
vi.mock('@/lib/api/use-register-pages', () => ({
  useRegisterPages: (url: string | null) => {
    asked.push(url)
    return {}
  },
}))

import { useBusinessUnitNames, useBusinessUnits } from '../use-business-units'

const tsFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.name === '__tests__'
      ? []
      : e.isDirectory()
        ? tsFiles(join(dir, e.name))
        : /\.tsx?$/.test(e.name)
          ? [join(dir, e.name)]
          : []
  )

describe('the lists of business units', () => {
  it('asks for no figures when only names are needed', () => {
    renderHook(() => useBusinessUnitNames())
    expect(asked.at(-1)).toBe('/api/v1/business-units?per_page=100&figures=none')
    renderHook(() => useBusinessUnitNames(false))
    expect(asked.at(-1)).toBeNull()
    renderHook(() => useBusinessUnits())
    expect(asked.at(-1)).toBe('/api/v1/business-units?per_page=100')
  })

  it('is read with figures only by the two pages that show them', () => {
    const readers = tsFiles('src')
      .filter((f) => /\buseBusinessUnits\b/.test(readFileSync(f, 'utf8')))
      .map((f) => f.replace(/\\/g, '/'))
      .sort()
    expect(readers).toEqual([
      'src/app/(dashboard)/(prioritization)/business-impact/page.tsx',
      'src/app/(dashboard)/(scoping)/business-units/page.tsx',
      'src/features/business-units/api/use-business-units.ts',
    ])
  })
})
