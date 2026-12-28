import type { Page } from '@playwright/test'

/**
 * Text sizes that jump out. One role, one size (src/styles/theme.css): body
 * text is 14px, and anything larger is a heading, a title, a figure or a
 * chart label that says so by its role class.
 *
 *   oversizeText  visible text whose computed size is above 14px and that is
 *                 not in a heading, a dialog, sheet or drawer title, a figure
 *                 or KPI role (text-page, text-dialog, text-section,
 *                 text-figure, text-figure-lead, text-hero, text-wall,
 *                 text-kpi, text-title), long text to read (text-read), a chart (svg, canvas), a
 *                 `data-raw-ok` area, or a field on iOS (16px there keeps
 *                 Safari from zooming). The usual cause is text with no size
 *                 class falling back to the browser's 16px, or a raw
 *                 text-base, text-lg or text-xl
 *   mixedSizes    two texts in one row, form field, menu or list item whose
 *                 sizes differ by 2px or more, where the larger one has no
 *                 role class and is not the 14px body size: a card title 14px
 *                 on one page and 16px on the next shows up here
 */

export type TextSizeBreaks = { oversizeText: string[]; mixedSizes: string[] }

export const TEXT_SIZE_KINDS: (keyof TextSizeBreaks)[] = ['oversizeText', 'mixedSizes']

/** The body size, in CSS px. Above it a text needs a role. */
export const BODY_PX = 14

export async function findTextSizes(
  page: Page,
  { scope = 'body' }: { scope?: string } = {}
): Promise<TextSizeBreaks> {
  return page.evaluate(
    ({ scope, bodyPx }) => {
      const out: TextSizeBreaks = { oversizeText: [], mixedSizes: [] }
      const roots = Array.from(document.querySelectorAll(scope))
      const short = (s: string | null | undefined, n = 40) =>
        (s ?? '').replace(/\s+/g, ' ').trim().slice(0, n)
      const unseen = (el: Element): boolean => {
        for (let a: Element | null = el; a; a = a.parentElement) {
          const cs = getComputedStyle(a)
          if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return true
          const r = a.getBoundingClientRect()
          if ((r.width <= 1 || r.height <= 1) && /hidden|clip/.test(cs.overflowX + cs.overflowY))
            return true
          if (cs.clip !== 'auto' && cs.clip !== '') return true
          if (/inset\(50%\)/.test(cs.clipPath)) return true
        }
        return false
      }
      const range = document.createRange()
      const drawn = (n: Node) => {
        range.selectNodeContents(n)
        return Array.from(range.getClientRects()).some((b) => b.width >= 1 && b.height >= 1)
      }
      const texts: { host: Element; text: string; px: number }[] = []
      for (const root of roots) {
        const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
        for (let n = tw.nextNode(); n; n = tw.nextNode()) {
          const host = n.parentElement
          const text = (n.textContent ?? '').trim()
          if (!host || !text) continue
          if (host.closest('script,style,template,noscript,svg,canvas')) continue
          if (host.closest('[data-slot*=skeleton],[class*=animate-pulse],[aria-busy="true"]'))
            continue
          if (unseen(host) || !drawn(n)) continue
          texts.push({ host, text, px: parseFloat(getComputedStyle(host).fontSize) || 0 })
        }
      }

      // A role class on the element or above it says the size is meant.
      const ROLE =
        /(^|\s)(max-md:|md:|lg:|sm:)?text-(page|dialog|section|card-title|figure|figure-lead|hero|wall|kpi|title|cap|cap-m|dense|code|meta|data|body|read)(\s|$)/
      const BIG_ROLE =
        /(^|\s)(max-md:|md:|lg:|sm:)?text-(page|dialog|section|figure|figure-lead|hero|wall|kpi|title|read)(\s|$)/
      const roleOf = (el: Element, re: RegExp, stop?: Element | null) => {
        for (let a: Element | null = el; a && a !== stop; a = a.parentElement)
          if (re.test(a.getAttribute('class') ?? '')) return true
        return false
      }
      const HEADING =
        'h1,h2,h3,h4,h5,h6,[role="heading"],[data-slot$="-title"],[data-slot="card-title"],[data-raw-ok],[data-slot="chart-container"],[class*="recharts"]'
      const touch =
        CSS.supports('-webkit-touch-callout', 'none') || matchMedia('(pointer: coarse)').matches
      const iosFields = touch
      const label = (host: Element) =>
        `${host.tagName.toLowerCase()}${
          host.getAttribute('class')
            ? '.' + host.getAttribute('class')!.split(/\s+/).slice(0, 3).join('.')
            : ''
        }`

      const over = new Map<string, number>()
      for (const { host, text, px } of texts) {
        if (px <= bodyPx + 0.01) continue
        if (host.closest(HEADING) || roleOf(host, BIG_ROLE)) continue
        if (iosFields && host.closest('input,textarea,select')) continue
        const key = `"${short(text, 36)}" at ${px}px (${label(host)})`
        over.set(key, (over.get(key) ?? 0) + 1)
      }
      // a field people type in or choose from must be 16px on a touch phone, or iOS zooms in
      if (touch && window.innerWidth < 768) {
        for (const f of Array.from(
          document.querySelectorAll(
            'input:not([type=checkbox],[type=radio],[type=hidden],[type=button],[type=submit],[type=range],[type=file]),textarea,select'
          )
        )) {
          const r = f.getBoundingClientRect()
          const px = parseFloat(getComputedStyle(f).fontSize)
          if (r.width > 0 && r.height > 0 && px < 16) {
            over.set(`field at ${px}px, under 16px on a touch phone (${label(f)})`, 1)
          }
        }
      }
      out.oversizeText.push(...Array.from(over.keys()).slice(0, 40))
      if (over.size > 40) out.oversizeText.push(`and ${over.size - 40} more oversize texts`)

      const GROUPS =
        'li,tr,[role="row"],[role="menuitem"],[role="option"],[role="listitem"],[data-slot="form-item"],[data-slot="field"],[data-slot="select-item"],[data-slot="dropdown-menu-item"],[data-slot="command-item"],[data-slot="card-header"],[data-slot="alert"]'
      const byGroup = new Map<Element, { host: Element; text: string; px: number }[]>()
      for (const t of texts) {
        if (t.host.closest(HEADING)) continue
        const g = t.host.closest(GROUPS)
        if (!g) continue
        if (!byGroup.has(g)) byGroup.set(g, [])
        byGroup.get(g)!.push(t)
      }
      const mixed = new Set<string>()
      for (const [g, list] of byGroup) {
        const sizes = list.map((t) => t.px)
        if (Math.max(...sizes) - Math.min(...sizes) < 2) continue
        for (const t of list) {
          if (t.px <= bodyPx + 0.01 || roleOf(t.host, ROLE, g)) continue
          const small = list.find((s) => t.px - s.px >= 2)
          if (small)
            mixed.add(
              `"${short(t.text, 28)}" ${t.px}px beside "${short(small.text, 28)}" ${small.px}px (${label(t.host)})`
            )
        }
      }
      out.mixedSizes.push(...Array.from(mixed).slice(0, 40))
      return out
    },
    { scope, bodyPx: BODY_PX }
  )
}
