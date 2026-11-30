/**
 * measure-columns.ts `cellCuts`: a cell whose text can end in an ellipsis
 * where it sits may give way; a cell whose text sits in a box that cannot
 * (an inline-flex row, a chip) keeps its content width (owner 2026-11-30:
 * "less than a minute ago" and "89%" cut bare).
 */
import { describe, expect, it } from 'vitest'
import { cellCuts } from '../measure-columns'

function cell(html: string, style = 'overflow:hidden;text-overflow:ellipsis') {
  const table = document.createElement('table')
  table.innerHTML = `<tbody><tr><td style="${style}">${html}</td></tr></tbody>`
  document.body.appendChild(table)
  return table.querySelector('td') as HTMLElement
}

const ELLIPSIS = 'display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'

describe('cellCuts', () => {
  it('is true for text straight in a cell that ends in an ellipsis', () => {
    expect(cellCuts(cell('Discover and fingerprint'))).toBe(true)
  })

  it('is true for text in its own ellipsis box', () => {
    expect(cellCuts(cell(`<span style="${ELLIPSIS}">Discover</span>`, ''))).toBe(true)
  })

  it('is false for text in an inline-flex row (the cell ellipsis does not reach it)', () => {
    expect(
      cellCuts(cell('<span style="display:inline-flex;gap:8px"><time>5 minutes ago</time></span>'))
    ).toBe(false)
  })

  it('is false when one text of the cell cannot end in an ellipsis', () => {
    expect(
      cellCuts(
        cell(
          `<span style="${ELLIPSIS}">Name</span><span style="display:inline-block">89%</span>`,
          ''
        )
      )
    ).toBe(false)
  })

  it('is false for a cell with no text (an icon keeps its width)', () => {
    expect(cellCuts(cell('<svg width="10" height="10"></svg>'))).toBe(false)
  })
})

describe('cellCuts for a title cell', () => {
  it('gives way when the name can end in an ellipsis beside a mark that cannot', () => {
    const html = `<div style="display:flex"><span style="${ELLIPSIS}">Payments platform</span><span style="flex:none">This session</span></div>`
    expect(cellCuts(cell(html, ''), true)).toBe(true)
    expect(cellCuts(cell(html, ''))).toBe(false)
  })
})

describe('cellCuts and a line clamp', () => {
  it('is false for a clamp kept on one line (it cuts bare), true where it wraps', () => {
    const clamp = (ws: string) =>
      `<span style="display:-webkit-box;-webkit-line-clamp:2;overflow:hidden;white-space:${ws}">Read assets, Change assets</span>`
    expect(cellCuts(cell(clamp('nowrap'), ''))).toBe(false)
    expect(cellCuts(cell(clamp('normal'), ''))).toBe(true)
  })
})

describe('cellCuts and a folding row', () => {
  it('is true for a row that folds its chips into "+N"', () => {
    const html = `<div style="display:flex"><span data-fit-key="a" style="display:inline-flex;flex:none">301</span><span data-fit-key="b" style="display:inline-flex;flex:none">443/https</span></div>`
    expect(cellCuts(cell(html, ''))).toBe(true)
  })
})
