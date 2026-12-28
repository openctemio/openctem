import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

import { COMMENT_MARKDOWN } from '@/features/activity/components/activity-items'

const css = readFileSync(resolve(__dirname, '../globals.css'), 'utf8')
/** The declarations of the rule with exactly this selector. */
const rule = (selector: string) => css.split(`\n  ${selector} {`)[1]?.split('\n  }')[0] ?? ''

/**
 * The renderer paints a page of its own: a white or near-black box and its own
 * greys and blue. Its stylesheet is in no layer, so only `!important` gets
 * past it. One place corrects it, for every text.
 */
describe('the look of rendered markdown', () => {
  it('has no box of its own', () => {
    expect(rule('.wmde-markdown')).toContain('background-color: transparent !important;')
    expect(rule('.wmde-markdown tr')).toContain('background-color: transparent !important;')
  })

  it('takes the text size of the place it stands in', () => {
    expect(rule('.wmde-markdown')).toContain('font-size: inherit !important;')
    expect(rule('.wmde-markdown')).toContain('line-height: inherit !important;')
  })

  it('keeps a list number on the first line of a text, and a tick box inside the text', () => {
    expect(rule('.wmde-markdown::before')).toContain('display: none !important;')
    expect(rule(".wmde-markdown input[type='checkbox']")).toContain(
      'margin-inline-start: -1.4em !important;'
    )
  })

  it.each([
    ['--color-fg-default', '--foreground'],
    ['--color-fg-muted', '--muted-foreground'],
    ['--color-canvas-default', '--background'],
    ['--color-canvas-subtle', '--muted'],
    ['--color-border-default', '--border'],
    ['--color-border-muted', '--border'],
    ['--color-accent-fg', '--signal-text'],
    ['--color-prettylights-syntax-comment', '--muted-foreground'],
  ])('takes %s from the page', (own, page) => {
    expect(rule('.wmde-markdown')).toContain(`${own}: var(${page}) !important;`)
  })

  it('tints inline code and keys so that they show on any ground', () => {
    expect(rule('.wmde-markdown')).toContain(
      '--color-neutral-muted: color-mix(in srgb, var(--foreground) 10%, transparent) !important;'
    )
  })

  it('starts table heads with their column, and leaves an alignment the text asks for', () => {
    expect(rule('.wmde-markdown th')).toBe('\n    text-align: start;')
  })

  it('draws no line under a heading and underlines its links like every other link', () => {
    expect(rule('.wmde-markdown :is(h1, h2)')).toContain('border-bottom: 0 !important;')
    expect(rule('.wmde-markdown a[href]:not(.anchor)')).toContain(
      'text-decoration-line: underline !important;'
    )
  })

  it('draws the tick boxes of a task list like the console, not like a disabled field', () => {
    const box = rule(".wmde-markdown input[type='checkbox']")
    expect(box).toContain('appearance: none;')
    expect(box).toContain('border: 1px solid var(--input);')
    const ticked = rule(".wmde-markdown input[type='checkbox']:checked")
    expect(ticked).toContain('background-color: var(--primary);')
    expect(rule(".wmde-markdown input[type='checkbox']:checked::before")).toContain(
      'background-color: var(--primary-foreground);'
    )
  })

  it('is not set again by a place that shows such a text', () => {
    const preview = readFileSync(
      resolve(__dirname, '../../components/document-workspace/text-preview.tsx'),
      'utf8'
    )
    for (const look of [COMMENT_MARKDOWN, preview])
      expect(look).not.toMatch(
        /bg-transparent|text-foreground|border-(0|border)|bg-muted|text-start/
      )
    // A document looks like every other long text, spacing and lists included.
    expect(preview).not.toContain('wmde-markdown')
  })
})
