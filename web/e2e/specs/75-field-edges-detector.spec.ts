import { test, expect, type Page } from '@playwright/test'
import { findFieldEdges } from '../helpers/field-edges'

/**
 * Self-test of helpers/field-edges.ts: it flags the shapes the settings pages
 * had (a capped field, a grid with an empty column at its end, a control in
 * the middle of its row) and stays quiet for the right layout.
 */
async function at(page: Page, body: string, width = 1104) {
  await page.setViewportSize({ width: width + 336, height: 900 })
  await page.setContent(
    `<!doctype html><html><head><style>
      *{box-sizing:border-box} body{margin:0;font:14px sans-serif}
      input,select{display:block;width:100%;height:32px}
      .two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
      .four{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}
    </style></head><body><main style="width:${width}px"><section data-slot="settings-section-body">${body}</section></main></body></html>`
  )
  return findFieldEdges(page)
}
const field = (name: string, style = '', attrs = '') =>
  `<div><label for="${name}">${name}</label><input id="${name}" style="${style}" ${attrs}></div>`

test.describe('field edges detector', { tag: ['@shell'] }, () => {
  test('flags a field with a cap of its own', async ({ page }) => {
    const found = await at(page, field('Address', 'max-width:640px'))
    expect(found.endGap).toEqual([
      '"Address" ends 464 px before its settings-section-body (640 of 1104 px)',
    ])
  })

  test('flags a field grid that ends in empty columns', async ({ page }) => {
    const found = await at(page, `<div class="four">${field('Name')}${field('Website')}</div>`)
    expect(found.endGap).toHaveLength(1)
    expect(found.endGap[0]).toMatch(/^"Website" ends 5\d\d px before/)
  })

  test('flags a prefixed field that stops early', async ({ page }) => {
    const found = await at(
      page,
      `<div><label for="slug">Slug</label><div style="display:flex"><span>app/</span><input id="slug" style="width:300px"></div></div>`
    )
    expect(found.endGap).toHaveLength(1)
  })

  test('flags a row whose control stands in the middle', async ({ page }) => {
    const found = await at(
      page,
      `<div data-slot="settings-row" style="display:grid;grid-template-columns:600px auto;justify-content:start"><div>Logo</div><div><button>Upload logo</button></div></div>`
    )
    expect(found.controlGap).toHaveLength(1)
    expect(found.controlGap[0]).toContain('the control of "Logo" ends')
  })

  test('flags a field longer than 60rem, also when its edges are right', async ({ page }) => {
    const found = await at(page, field('Address'), 1500)
    expect(found).toEqual({
      endGap: [],
      controlGap: [],
      tooLong: ['"Address" is 1500 px long'],
    })
  })

  test('flags a number as wide as a field beside an empty column', async ({ page }) => {
    const found = await at(page, `<div class="two">${field('Hour', '', 'type="number"')}</div>`)
    expect(found.endGap).toHaveLength(1)
  })

  test('is quiet for a field beside a value shown as text', async ({ page }) => {
    const found = await at(
      page,
      `<div class="two">${field('Title')}<div><label>Campaign</label><p>Spring test</p></div></div>`
    )
    expect(found.endGap).toEqual([])
  })

  test('takes a frame drawn round one field as the field', async ({ page }) => {
    const box = 'border:1px solid;padding:0 12px'
    const found = await at(
      page,
      `<div><label for="t">Targets</label><div style="${box}"><input id="t"></div></div>`,
      900
    )
    expect(found).toEqual({ endGap: [], controlGap: [], tooLong: [] })
  })

  test('is quiet for halves, full rows and a button beside the field', async ({ page }) => {
    const found = await at(
      page,
      `<div class="two">${field('Name')}${field('Website')}</div>${field('Address')}
       <div><label for="path">Path</label><div style="display:flex;gap:8px"><input id="path"><button>Browse</button></div></div>
       <div data-slot="settings-row" style="display:flex;justify-content:space-between"><div>Logo</div><div><button>Upload logo</button></div></div>`,
      960
    )
    expect(found).toEqual({ endGap: [], controlGap: [], tooLong: [] })
  })

  test('is quiet for a value that is short on purpose, and for a toolbar', async ({ page }) => {
    const found = await at(
      page,
      `${field('Port', 'width:80px', 'type="number"')}${field('Code', 'width:160px', 'class="w-field-short"')}
       <div role="toolbar"><input aria-label="Filter" style="width:200px"></div>`
    )
    expect(found.endGap).toEqual([])
  })
})
