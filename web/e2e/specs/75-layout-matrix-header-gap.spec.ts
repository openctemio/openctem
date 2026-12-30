import { test, expect, type Page } from '@playwright/test'
import { findHeaderGaps } from '../helpers/header-gap'
import { findMatrixBreaks, MATRIX_KINDS } from '../helpers/layout-matrix'

/**
 * Self-test of headerGap (helpers/header-gap.ts): two neighbouring table
 * header sort buttons that overlap or nearly touch fail; 2 px and more pass.
 * The shared header once bled its button 2 px past its cell on both sides of
 * a column edge, and the general overlap checks never saw it (an overlap of
 * 2 px or less, between undrawn ghost buttons).
 */

/**
 * Two 120 px header cells; the first sort button ends at the cell's end, the
 * second starts `gap` px after it (a negative gap overlaps).
 */
function header(gap: number, { dir = 'ltr', role = false } = {}) {
  const btn = (label: string, style: string) =>
    `<button data-slot="sort-button" style="position:absolute;top:4px;height:28px;width:80px;padding:0;border:0;background:none;${style}">${label}</button>`
  const cell = (label: string, style: string) =>
    role
      ? `<div role="columnheader" style="position:relative;width:120px;height:36px">${btn(label, style)}</div>`
      : `<th style="position:relative;width:120px;height:36px;padding:0">${btn(label, style)}</th>`
  // In the first cell the button ends at the cell's end; in the second it
  // starts `gap` px after that edge (negative: reaches back into the first).
  const first = cell('Findings', dir === 'rtl' ? 'left:0' : 'right:0')
  const second = cell('Risk score', dir === 'rtl' ? `right:${gap}px` : `left:${gap}px`)
  const row = role
    ? `<div role="table"><div role="row" style="display:flex">${first}${second}</div></div>`
    : `<table style="border-collapse:collapse;table-layout:fixed"><thead><tr>${first}${second}</tr></thead></table>`
  return `<!doctype html><html lang="en" dir="${dir}"><body style="margin:0;font:14px sans-serif"><main style="padding:16px">${row}</main></body></html>`
}

async function gaps(p: Page, html: string) {
  await p.setViewportSize({ width: 1280, height: 600 })
  await p.setContent(html)
  return (await findHeaderGaps(p)).headerGap
}

test.describe('layout matrix detector: header target gap', { tag: ['@shell'] }, () => {
  test('flags sort buttons that overlap by 4 px', async ({ page }) => {
    const found = await gaps(page, header(-4))
    expect(found).toEqual(['header targets "Findings" and "Risk score" overlap by 4 px'])
  })

  test('flags sort buttons that touch', async ({ page }) => {
    const found = await gaps(page, header(0))
    expect(found).toEqual(['header targets "Findings" and "Risk score" 0 px apart (2 needed)'])
  })

  test('flags sort buttons 1 px apart', async ({ page }) => {
    const found = await gaps(page, header(1))
    expect(found).toEqual(['header targets "Findings" and "Risk score" 1 px apart (2 needed)'])
  })

  test('is quiet at 2 px and at the 4 px the shared header keeps', async ({ page }) => {
    expect(await gaps(page, header(2))).toEqual([])
    expect(await gaps(page, header(4))).toEqual([])
  })

  test('measures a role=columnheader grid and a right-to-left page too', async ({ page }) => {
    expect(await gaps(page, header(-4, { role: true }))).toHaveLength(1)
    expect(await gaps(page, header(1, { dir: 'rtl' }))).toHaveLength(1)
    expect(await gaps(page, header(4, { dir: 'rtl' }))).toEqual([])
  })

  test('is quiet for two targets inside one header cell', async ({ page }) => {
    await page.setContent(
      `<!doctype html><html><body><main><table><thead><tr><th style="white-space:nowrap">` +
        `<button data-slot="sort-button" style="margin:0;border:0">Name</button>` +
        `<button aria-label="About this column" style="margin:0;border:0">?</button>` +
        `</th></tr></thead></table></main></body></html>`
    )
    expect((await findHeaderGaps(page)).headerGap).toEqual([])
  })

  test('fails the matrix run: headerGap is a gating kind', async ({ page }) => {
    expect(MATRIX_KINDS).toContain('headerGap')
    await page.setViewportSize({ width: 1280, height: 600 })
    await page.setContent(header(-4))
    expect((await findMatrixBreaks(page)).headerGap).toHaveLength(1)
  })
})
