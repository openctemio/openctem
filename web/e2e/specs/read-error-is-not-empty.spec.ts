import { test, expect } from '../fixtures/authenticated-page'
import { claimsOnEveryTab, failReads } from '../helpers/failed-reads'
import { staticRoutes } from '../helpers/routes'

/**
 * A read that failed is never told as "nothing here"
 * (server/docs/specs/read-error-is-not-empty.md): with every read answering
 * 500, no page and no tab shows an empty state, a tick or a 0. The routes come
 * from the app directory, so a new page is covered the day it is added.
 */

/** Views of a page that are not tabs. */
const VIEWS = [
  '/scope?view=out',
  '/scope?view=undecided',
  '/scope?view=pending',
  '/attack-surface/exposures?view=assets',
  '/credentials?view=identities',
  '/findings/approvals?view=groups',
]

/** What a page may still say, with the reason. */
const SAID_WITHOUT_A_READ: Record<string, RegExp> = {
  // Not about data: who may create organizations here, and "type a host".
  '/settings/tenant/create': /Organizations are created by/,
  '/scans/lookup': /Did this traffic come from our scans/,
  // It does say that the read failed, in the empty state's block.
  '/attack-surface/posture': /Could not load the posture/,
  // This visit's own decisions, counted in the browser. The queue's own count
  // still says 0 here.
  '/findings/triage': /"0 (to undo|decided|in the queue)/,
  // How many fields of the form are filled in.
  '/pentest/findings/new': /Ready to submit/,
}

for (const path of [...staticRoutes(), ...VIEWS])
  test(`failed reads are not told as empty on ${path}`, { tag: ['@shell'] }, async ({ page }) => {
    test.setTimeout(180_000)
    await page.setViewportSize({ width: 1440, height: 1000 })
    await failReads(page)
    const allowed = SAID_WITHOUT_A_READ[path]
    const claimed = await claimsOnEveryTab(page, path)
    expect(claimed.filter((c) => !allowed?.test(c))).toEqual([])
  })
