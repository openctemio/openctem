import { readFileSync, readdirSync, statSync } from 'node:fs'
import path from 'node:path'
import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { PAGE_GUTTER, ShellNoticeFrame } from '@/components/layout/main'
import { PageStack } from '../page-stack'

/**
 * Page widths (web/docs/ui-style-contract.md, "Page widths"): a page declares
 * its width on its outer PageStack and the rules live in globals.css, so no
 * page sets a width of its own and the shell's notices follow the page.
 */

const web = path.resolve(__dirname, '../../../../..')

function files(dir: string): string[] {
  const out: string[] = []
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name)
    if (name === '__tests__' || name === 'node_modules') continue
    if (statSync(full).isDirectory()) out.push(...files(full))
    else if (/\.tsx?$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(full)
  }
  return out
}

const sources = ['src/app', 'src/features', 'console/src'].flatMap((d) =>
  files(path.join(web, d)).map((f) => ({
    file: path.relative(web, f),
    text: readFileSync(f, 'utf8'),
  }))
)

describe('PageStack width', () => {
  it('is full by default (no attribute) and declares form, wide and prose', () => {
    const { container, rerender } = render(<PageStack />)
    const stack = () => container.querySelector('[data-slot="page-stack"]') as HTMLElement
    expect(stack().hasAttribute('data-page-width')).toBe(false)
    for (const width of ['form', 'wide', 'prose'] as const) {
      rerender(<PageStack width={width} />)
      expect(stack().dataset.pageWidth).toBe(width)
    }
    rerender(<PageStack width="full" />)
    expect(stack().hasAttribute('data-page-width')).toBe(false)
  })
})

describe('shell notices', () => {
  it('take the page gutter and the page column', () => {
    const { container } = render(
      <ShellNoticeFrame className="pt-2">
        <p>notice</p>
      </ShellNoticeFrame>
    )
    const outer = container.firstElementChild as HTMLElement
    for (const c of PAGE_GUTTER.split(' ')) expect(outer.className).toContain(c)
    expect(outer.querySelector(':scope > [data-slot="page-notice-frame"]')).toHaveTextContent(
      'notice'
    )
  })
})

describe('globals.css page width rules', () => {
  const css = readFileSync(path.join(web, 'src/app/globals.css'), 'utf8')
  it('keeps one page frame: no declared width caps or centres the page', () => {
    // Every page shares the main area's two edges (owner 2026-12-20: pages
    // were out of step, a settings page centred beside a full-width one).
    expect(css).not.toMatch(/\[data-page-width=[^\]]*\][^{]*\{[^}]*(max-width|margin-inline)/)
    expect(css).not.toMatch(/page-notice-frame'\][^{]*\{[^}]*(max-width|margin-inline)/)
  })

  it('stands a settings heading beside its rows only in a form page', () => {
    expect(css).toMatch(/\[data-page-width='form'\]\s*:is\(\[data-slot='settings-section'\]/)
    // The rows fill the rest; past --page-form-rows the heading's column does.
    expect(css.replace(/\s+/g, '')).toContain(
      'grid-template-columns:minmax(var(--page-form-aside),1fr)minmax(0,var(--page-form-rows));'
    )
    expect(css).toContain("[data-rows='table']")
    // The title and the first row's first line stand on one line.
    expect(css).toContain('align-items: first baseline;')
  })

  it('gives no field a maximum width: its section, card or dialog owns the edges', () => {
    // One global cap (40rem) ended every field of a form at another place than
    // the section's rows and buttons (owner 2026-12-26).
    const capped = [...css.matchAll(/([^{}]*)\{([^{}]*)\}/g)]
      .filter(([, sel]) =>
        /\b(input|select|textarea|combobox)\b/.test(sel.replace(/\/\*[\s\S]*?\*\//g, ''))
      )
      .filter(([, , body]) => /max-width:(?!\s*(?:100%|none))/.test(body))
      .map(([, sel]) => sel.trim())
    expect(capped).toEqual([])
  })
})

describe('no page sets its own width', () => {
  it('no labelled field carries a cap (a short value takes w-field-short on its control)', () => {
    const offenders = sources.flatMap(({ file, text }) =>
      [
        ...text.matchAll(/<(?:SettingsField|FormField)\b[^>]*?\bclassName="[^"]*\bmax-w-[^"]*"/g),
      ].map((m) => `${file}: ${m[0].replace(/\s+/g, ' ')}`)
    )
    expect(offenders).toEqual([])
  })

  it('no PageStack carries a max-width or a centring of its own', () => {
    const offenders = sources.flatMap(({ file, text }) =>
      [...text.matchAll(/<PageStack[^>]*className="[^"]*\b(max-w-|mx-auto)/g)].map(
        (m) => `${file}: ${m[0]}`
      )
    )
    expect(offenders).toEqual([])
  })

  it('no block takes a page width token by hand (the page frame belongs to the shell)', () => {
    const offenders = sources
      .filter(({ text }) => /\bmax-w-page-(form|wide|prose)\b/.test(text))
      .map((s) => s.file)
    expect(offenders).toEqual([])
  })

  it('no block takes the settings column width by hand (SettingsPage and width="form" own it)', () => {
    const offenders = sources
      .filter(({ text }) => /\bmax-w-settings\b/.test(text))
      .map((s) => s.file)
    expect(offenders).toEqual([])
  })

  it('no paragraph sets its own reading measure (one rule in globals.css)', () => {
    const offenders = sources.flatMap(({ file, text }) =>
      [...text.matchAll(/className="([^"]*\b(max-w-prose|max-w-\[\d+ch\])[^"]*)"/g)]
        // A one-line label cut by an ellipsis is a truncation, not a measure.
        .filter((m) => !/\btruncate\b/.test(m[1]))
        .map((m) => `${file}: ${m[2]}`)
    )
    expect(offenders).toEqual([])
  })
})
