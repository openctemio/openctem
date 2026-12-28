import type { Page, Route } from '@playwright/test'
import { test, expect } from '../fixtures/authenticated-page'
import { isFindingsList } from '../helpers/findings-list'
import { needsSeeded } from '../helpers/seed'

/**
 * The finding page's Proof of fix block: one row per way to prove the fix,
 * each with its state and its own actions, at a desktop and a phone width.
 *
 * Regressions this guards (owner report: "the functions are scattered"):
 *   1. Retest appeared three times (a Verification card row, a Retest panel,
 *      a Retest check block). It is one row now.
 *   2. "Import newer results" and "Add check" sat in another card's header,
 *      away from Retest; "Checklist" away from Evidence review.
 *   3. A disabled "Retest now" gave no reason next to it.
 *   4. A tick or a cross did not say whether a method was available, done or
 *      passed. Each row says Available, Not available, In progress, Passed or
 *      Failed in words.
 *   5. Nothing said what to do next: one primary button now.
 *
 * The finding is a real one from the list; its verification plan, retests
 * and retest check are answered here, so every state is shown whatever the
 * seed holds. Nothing is sent to a target: no action is pressed except the
 * phone's menu.
 */

const OPEN_STATUSES = new Set(['new', 'confirmed', 'in_progress', 'fix_applied', 'in_review'])

type Plan = Record<string, unknown>

/** The owner's case: a critical finding imported from a scan report. */
function importedPlan(
  id: string,
  checklist: Plan = { state: 'in_progress', incomplete: ['register_updated'], fresh: false }
): Plan {
  return {
    finding_id: id,
    status: 'confirmed',
    tier: 'critical',
    requirement: 'second_person_or_retest',
    second_person_required: true,
    proof_present: false,
    methods: [
      { kind: 'retest', available: false, counts_as_proof: true, reason: 'reimport_to_verify' },
      {
        kind: 'covered_scan',
        available: true,
        recommended: true,
        counts_as_proof: true,
        automatic: true,
      },
      { kind: 'evidence_review', available: true, counts_as_proof: true },
      {
        kind: 'safe_check',
        available: false,
        counts_as_proof: false,
        reason: 'asset_not_network_addressable',
      },
    ],
    evidence: { checklist },
  }
}

/** A network finding: the retest failed, the checklist is signed off. */
function retestedPlan(id: string): Plan {
  return {
    finding_id: id,
    status: 'confirmed',
    tier: 'high',
    requirement: 'checklist_or_retest',
    second_person_required: false,
    proof_present: true,
    methods: [
      { kind: 'retest', available: true, recommended: true, counts_as_proof: true },
      { kind: 'evidence_review', available: true, counts_as_proof: true },
    ],
    evidence: {
      retest: { outcome: 'still_vulnerable', fresh: true, completed_at: '2026-11-30T10:00:00Z' },
      checklist: { state: 'complete', fresh: true, completed_at: '2026-11-30T11:00:00Z' },
    },
  }
}

function retestRow(id: string, over: Record<string, unknown>) {
  return {
    id: 'rt-e2e',
    finding_id: id,
    trigger: 'manual',
    status: 'completed',
    prior_status: 'confirmed',
    target: 'https://shop.example.com/admin',
    created_at: '2026-11-30T10:00:00Z',
    completed_at: '2026-11-30T10:01:00Z',
    ...over,
  }
}

async function answer(
  page: Page,
  id: string,
  plan: Plan,
  retests: { data: unknown[]; can_retest: boolean; strategy?: unknown }
) {
  const json = (body: unknown) => (route: Route) =>
    route.fulfill({ contentType: 'application/json', body: JSON.stringify(body) })
  // The page reads the finding through GET /findings/{id}/view, whose parts
  // answer the panels' own reads from memory (view-prime.ts): a primed read
  // never reaches the network, so a mock of the panel URL would not be asked.
  // Drop this finding's three panel parts from the real view; the panels then
  // read their URLs, answered below.
  await page.route(new RegExp(`/api/v1/findings/${id}/view(\\?.*)?$`), async (route) => {
    const res = await route.fetch()
    let body: { parts?: Record<string, unknown> } | null = null
    try {
      body = (await res.json()) as { parts?: Record<string, unknown> }
    } catch {
      return route.fulfill({ response: res })
    }
    for (const url of Object.keys(body?.parts ?? {})) {
      if (/\/(verification|retests|retest-check)(\?|$)/.test(url)) delete body!.parts![url]
    }
    return route.fulfill({ response: res, json: body })
  })
  await page.route(new RegExp(`/api/v1/findings/${id}/verification(\\?.*)?$`), json(plan))
  await page.route(
    new RegExp(`/api/v1/findings/${id}/retests(\\?.*)?$`),
    json({ total: retests.data.length, page: 1, per_page: 20, total_pages: 1, ...retests })
  )
  await page.route(
    new RegExp(`/api/v1/findings/${id}/retest-check(\\?.*)?$`),
    json({ check: null })
  )
}

async function openFinding(page: Page): Promise<string | null> {
  const res = page.waitForResponse((r) => isFindingsList(r.url()) && r.ok(), {
    timeout: 60_000,
  })
  await page.goto('/findings')
  const body = (await (await res).json()) as { data?: { id: string; status?: string }[] }
  return (body.data ?? []).find((f) => OPEN_STATUSES.has(f.status ?? ''))?.id ?? null
}

const row = (page: Page, kind: string) =>
  page.locator(`[data-slot="proof-method"][data-method="${kind}"]`)

async function noSideScroll(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth
  )
  expect(overflow, 'the page never scrolls sideways').toBeLessThanOrEqual(1)
}

test.describe('Finding proof of fix', { tag: ['@findings'] }, () => {
  for (const width of [1280, 390]) {
    const phone = width < 768

    test(`one row per method with its state and its actions at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      const id = await openFinding(page)
      needsSeeded(!!id, 'an open finding')
      await answer(page, id!, importedPlan(id!), { data: [], can_retest: false })
      await page.goto(`/findings/${id}`)

      const block = page.getByRole('region', { name: 'Proof of fix' })
      await expect(block).toBeVisible({ timeout: 30_000 })
      await expect(block.locator('[data-slot="proof-summary"]')).toContainText(
        'To close: a passing retest, or a checklist another person signs.'
      )
      await expect(block.locator('[data-slot="proof-summary"]')).toContainText('Not proven yet')

      // Retest once, with its reason and its own actions.
      await expect(block.locator('[data-method="retest"]')).toHaveCount(1)
      await expect(block.getByRole('heading', { name: /^Retest$/ })).toHaveCount(0)
      await expect(row(page, 'retest')).toHaveAttribute('data-state', 'unavailable')
      await expect(row(page, 'retest')).toContainText('Not available')
      await expect(row(page, 'retest')).toContainText('import a newer report of the same scan')
      await expect(
        row(page, 'retest').getByRole('button', { name: /Import newer results/ })
      ).toBeVisible()
      await expect(row(page, 'retest').getByRole('button', { name: /Add check/ })).toBeVisible()
      await expect(row(page, 'retest').getByRole('button', { name: /Retest now/ })).toHaveCount(0)

      // The recommended method first.
      await expect(block.locator('[data-slot="proof-method"]').first()).toHaveAttribute(
        'data-method',
        'covered_scan'
      )
      await expect(row(page, 'covered_scan')).toHaveAttribute('data-state', 'available')
      await expect(row(page, 'covered_scan')).toContainText('Recommended')

      // The checklist where it belongs, with its progress.
      await expect(row(page, 'evidence_review')).toHaveAttribute('data-state', 'running')
      await expect(row(page, 'evidence_review')).toContainText('In progress: 2 of 3')
      await expect(
        row(page, 'evidence_review').getByRole('button', { name: /Open checklist/ })
      ).toBeVisible()

      await expect(row(page, 'safe_check')).toContainText('The asset has no network address')

      // One next step.
      await expect(block.locator('[data-primary="true"]')).toHaveCount(1)
      await expect(block.locator('[data-primary="true"]')).toHaveAttribute('data-action', 'import')

      // Actions stay inside the block; on a phone a row stacks (actions under its name).
      const blockBox = (await block.boundingBox())!
      for (const kind of ['retest', 'evidence_review']) {
        const r = row(page, kind)
        const actions = (await r.locator('[data-slot="proof-method-actions"]').boundingBox())!
        expect(actions.x + actions.width).toBeLessThanOrEqual(blockBox.x + blockBox.width + 1)
        if (phone) {
          const name = (await r.locator('span').first().boundingBox())!
          expect(actions.y, `${kind}: actions under the name`).toBeGreaterThanOrEqual(
            name.y + name.height - 1
          )
        }
      }
      await noSideScroll(page)
    })

    test(`passed, failed and in progress read in words at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      const id = await openFinding(page)
      needsSeeded(!!id, 'an open finding')
      await answer(page, id!, retestedPlan(id!), {
        data: [retestRow(id!, { outcome: 'still_vulnerable', result_status: 'confirmed' })],
        can_retest: true,
        strategy: { kind: 'template', rule: 'exposed-admin-panel', tool: 'nuclei' },
      })
      await page.goto(`/findings/${id}`)

      const block = page.getByRole('region', { name: 'Proof of fix' })
      await expect(block).toBeVisible({ timeout: 30_000 })
      await expect(block.locator('[data-slot="proof-summary"]')).toContainText('Proven')
      await expect(row(page, 'retest')).toHaveAttribute('data-state', 'failed')
      await expect(row(page, 'retest')).toContainText('Failed')
      await expect(row(page, 'retest')).toContainText('Still vulnerable')
      await expect(row(page, 'evidence_review')).toHaveAttribute('data-state', 'passed')
      await expect(row(page, 'evidence_review')).toContainText('Signed off')
      // Proven: nothing left to push, so no primary button.
      await expect(block.locator('[data-primary="true"]')).toHaveCount(0)

      if (phone) {
        // With no primary, the row's actions open from one menu (an anchored
        // menu, or a bottom sheet when it does not fit).
        const menu = row(page, 'retest').getByRole('button', { name: 'Actions for Retest' })
        await expect(menu).toBeVisible()
        await menu.click()
        await expect(
          page
            .getByRole('menuitem', { name: /Details/ })
            .or(page.getByRole('dialog').getByRole('button', { name: /Details/ }))
        ).toBeVisible()
        await page.keyboard.press('Escape')
      } else {
        for (const name of [/Retest now/, /Add check/, /Details/]) {
          await expect(row(page, 'retest').getByRole('button', { name })).toBeVisible()
        }
      }
      await noSideScroll(page)
    })

    test(`a running retest is In progress, with Retest now off at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      const id = await openFinding(page)
      needsSeeded(!!id, 'an open finding')
      const plan = retestedPlan(id!)
      plan.proof_present = false
      plan.evidence = { checklist: { state: 'none', fresh: false } }
      await answer(page, id!, plan, {
        data: [retestRow(id!, { status: 'pending', completed_at: undefined })],
        can_retest: true,
        strategy: { kind: 'template', rule: 'exposed-admin-panel', tool: 'nuclei' },
      })
      await page.goto(`/findings/${id}`)

      const block = page.getByRole('region', { name: 'Proof of fix' })
      await expect(block).toBeVisible({ timeout: 30_000 })
      await expect(block.locator('[data-slot="proof-summary"]')).toContainText('Retest running')
      await expect(row(page, 'retest')).toHaveAttribute('data-state', 'running')
      if (phone) {
        // The checklist is the one button; Retest now sits in the row's menu.
        await row(page, 'retest').getByRole('button', { name: 'Actions for Retest' }).click()
        await expect(
          page
            .getByRole('menuitem', { name: /Retest now/ })
            .or(page.getByRole('dialog').getByRole('button', { name: /Retest now/ }))
        ).toBeDisabled()
        await page.keyboard.press('Escape')
      } else {
        await expect(row(page, 'retest').getByRole('button', { name: /Retest now/ })).toBeDisabled()
      }
      // The next step is the checklist while the retest runs.
      await expect(block.locator('[data-primary="true"]')).toHaveAttribute(
        'data-action',
        'checklist'
      )
      await noSideScroll(page)
    })
  }

  test('the Fix row keeps Remediation plan next to its title', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 })
    const id = await openFinding(page)
    needsSeeded(!!id, 'an open finding')
    await page.goto(`/findings/${id}`)
    const title = page.locator('[data-slot="finding-fix-title"]')
    const drawn = await title.waitFor({ timeout: 30_000 }).then(
      () => true,
      () => false
    )
    needsSeeded(drawn, 'an open finding whose scanner says how to fix it')
    const heading = (await title.getByRole('heading', { name: 'Fix' }).boundingBox())!
    const link = (await title.getByRole('button', { name: /Remediation plan/ }).boundingBox())!
    // Right after the title, never at the far end of a wide row.
    expect(link.x - (heading.x + heading.width)).toBeLessThan(40)
  })
})
