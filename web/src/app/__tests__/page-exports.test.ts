import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

const APP = path.join(process.cwd(), 'src/app')

/** What Next.js reads from a page file. Its build refuses any other export. */
const ALLOWED =
  /^(default|metadata|viewport|dynamic|dynamicParams|revalidate|fetchCache|runtime|preferredRegion|maxDuration|config|generate(StaticParams|Metadata|Viewport))$/

const exportsOf = (source: string) =>
  [
    ...source.matchAll(
      /^export (?:async )?(?:const|let|function\*?|class|enum) (\w+)|^export (default)\b/gm
    ),
  ].map((m) => m[1] ?? m[2])

describe('page files', () => {
  it('export only what Next.js knows', () => {
    const pages = readdirSync(APP, { recursive: true, encoding: 'utf8' }).filter(
      (f) => path.basename(f) === 'page.tsx'
    )
    expect(pages.length).toBeGreaterThan(50)
    const extra = pages.flatMap((f) =>
      exportsOf(readFileSync(path.join(APP, f), 'utf8'))
        .filter((name) => !ALLOWED.test(name))
        .map((name) => `${f}: ${name}`)
    )
    expect(extra).toEqual([])
  })
})
