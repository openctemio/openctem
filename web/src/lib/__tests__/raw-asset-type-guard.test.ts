/**
 * An asset type is shown in words ("Cloud account"), never as its code
 * ("cloud_account"): JSX renders it through getAssetTypeLabel
 * (features/assets/lib/asset-type-icon.ts). Found on emerging threats, the
 * duplicates queue and component usages with the full-coverage seed, and as
 * `{asset.type}` in the asset pickers of teams, asset groups and findings.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '..', '..')
const SKIP = new Set(['__tests__', '__mocks__', 'generated', 'dictionaries', 'node_modules'])

function tsx(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory()) return SKIP.has(name) ? [] : tsx(path)
    return name.endsWith('.tsx') && !/\.(test|spec|stories)\.tsx$/.test(name) ? [path] : []
  })
}

describe('raw asset type in JSX', () => {
  it('renders no `{x.asset_type}` or `{asset.type}` as text', () => {
    const offenders = tsx(SRC).flatMap((file) =>
      readFileSync(file, 'utf8')
        .split('\n')
        .map((line, i) => ({ line, i }))
        .filter(({ line }) =>
          /^\s*\{(?:[\w.?]+\.asset_type|asset\??\.type)\}\s*$|>\{(?:[\w.?]+\.asset_type|asset\??\.type)\}</.test(
            line
          )
        )
        .map(({ i }) => `${relative(SRC, file)}:${i + 1}`)
    )
    expect(offenders).toEqual([])
  })
})
