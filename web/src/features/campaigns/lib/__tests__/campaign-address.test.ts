import { describe, expect, it } from 'vitest'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

import { campaignHref, pentestFindingsHref } from '@/features/pentest/lib/campaign-links'
import { campaignDetailHref } from '@/features/campaigns/api/campaigns-api'

// One address for every campaign: /campaigns/<id>, never a per-kind page address.

describe('campaign links', () => {
  it('every link to a campaign uses /campaigns/<id>', () => {
    expect(campaignDetailHref('test', 'c1')).toBe('/campaigns/c1')
    expect(campaignDetailHref('fix', 'c1')).toBe('/campaigns/c1')
    expect(campaignHref('c1')).toBe('/campaigns/c1')
    expect(campaignHref('c1', 'findings')).toBe('/campaigns/c1?view=findings')
    expect(pentestFindingsHref('c1')).toBe('/campaigns/c1?view=findings')
  })
})

const SRC = join(__dirname, '..', '..', '..', '..')

function files(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir)) {
    const f = join(dir, e)
    if (statSync(f).isDirectory()) {
      if (e !== 'node_modules' && e !== '__tests__' && e !== 'generated') files(f, out)
    } else if (/\.(ts|tsx)$/.test(e) && !/\.test\./.test(e)) out.push(f)
  }
  return out
}

// A page address starts a string right after its quote: '/pentest/campaigns...'.
// API paths start with /api/v1/, the upload allow-list and the redirects are the
// only other places that name the old paths.
const ALLOWED = new Set(['config/legacy-routes.ts'])
const OLD_PAGE = /['"`]\/(pentest|remediation)\/campaigns/

describe('campaign page addresses', () => {
  it('no source builds an old per-kind campaign page address', () => {
    const bad = files(SRC)
      .filter((f) => !ALLOWED.has(relative(SRC, f)))
      .filter((f) => OLD_PAGE.test(readFileSync(f, 'utf8')))
      .map((f) => relative(SRC, f))
    expect(bad).toEqual([])
  })
})
