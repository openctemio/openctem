import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const css = readFileSync(resolve(__dirname, '../globals.css'), 'utf8')

/** One size for the page: text with no size class is body text, not the browser's 16px. */
describe('root text size', () => {
  it('gives body the body role', () => {
    const body = css.match(/\n {2}body \{[^}]*\}/)?.[0] ?? ''
    expect(body).toMatch(/@apply[^;]*\btext-body\b/)
  })

  it('forces 16px on iOS phones whatever the pointer reports', () => {
    expect(css).toMatch(
      /@supports \(-webkit-touch-callout: none\)\s*\{\s*@media[^{]*max-width: 767px[^{]*\{[^}]*font-size: 16px/
    )
  })

  it('forces 16px on fields for every touch phone (pointer: coarse), not for a mouse', () => {
    expect(css).toMatch(
      /@media screen and \(max-width: 767px\) and \(pointer: coarse\)\s*\{\s*input,\s*select,\s*textarea\s*\{\s*font-size: 16px !important;/
    )
  })

  it('the kit fields are 14px', () => {
    for (const f of ['input', 'textarea', 'select', 'command']) {
      const s = readFileSync(resolve(__dirname, `../../components/ui/${f}.tsx`), 'utf8')
      expect(s).not.toMatch(/['" ]text-base\b/)
    }
  })
})
