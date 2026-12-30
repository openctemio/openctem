import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

/**
 * The asset list stops counting at 10,000. Whoever reads its `total` from
 * useAssets reads `totalCapped` with it, or a number that stopped is shown as
 * the exact one.
 */
const SRC = join(__dirname, '../../../..')
const READ = /const \{([^{}]*)\} = useAssets\(/g

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (e.name === '__tests__' || e.name === 'node_modules') return []
    const path = join(dir, e.name)
    if (e.isDirectory()) return sources(path)
    return /\.tsx?$/.test(e.name) ? [path] : []
  })
}

/** Totals that are only compared with 0, by the name they are read as. */
const NOT_SHOWN = ['total: waitingNames']

const takes = (names: string, name: string) =>
  names.split(',').some((n) => n.trim().split(':')[0].trim() === name)

describe('readers of the asset total', () => {
  const reads = sources(SRC).flatMap((file) =>
    [...readFileSync(file, 'utf8').matchAll(READ)].map((m) => ({
      file: relative(SRC, file),
      names: m[1],
    }))
  )

  it('finds the reads', () => {
    expect(reads.filter((r) => takes(r.names, 'total')).length).toBeGreaterThan(5)
  })

  it('take totalCapped with total', () => {
    const alone = reads
      .filter((r) => takes(r.names, 'total') && !takes(r.names, 'totalCapped'))
      .filter((r) => !NOT_SHOWN.some((n) => r.names.includes(n)))
      .map((r) => r.file)
    expect(alone, 'show the total with formatTotal(total, totalCapped, t)').toEqual([])
  })
})
