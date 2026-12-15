/**
 * DOM checks of the layout pass, run in the page (page.evaluate). They read
 * boxes only, so the same DOM gives the same answer every run:
 *
 *   sideways  the document is wider than the viewport (horizontal page scroll)
 *   clipped   an element cuts its own text off: overflow hidden or clip with
 *             content wider or taller than its box, and no ellipsis or line
 *             clamp (intended truncation is allowed); a control whose text
 *             spills outside it; or text or a field pushed past the edge of
 *             an ancestor that clips (a card, a dialog); a switch, check
 *             box or radio squeezed narrower than what it draws (its thumb
 *             past its own edge) or cut by a box that clips
 *   overlap   two visible interactive elements cover each other by more than
 *             2 px in both directions (line boxes, so wrapped links count
 *             per line), neither inside the other; a button drawn inside a
 *             field (show password, clear) is an adornment, not an overlap
 *   popup     an open menu, popover or select list comes nearer a screen edge
 *             than the 16 px gutter (8 for a phone top-bar sheet as wide as
 *             the screen less 16), or an action sheet is not inside the
 *             viewport
 *   target    a row of a phone action sheet is shorter than 44 px
 *   tabs      tabs of one strip (with its "More" button) whose vertical centres
 *             differ by more than 1 px, or a count chip that reaches into the
 *             2 px underline at the foot of its tab
 *
 * Elements hidden from everyone (display none, visibility hidden, opacity 0,
 * zero size) and screen-reader-only text (clipped to 1 px on purpose) are
 * skipped. The clipped and overlap checks also skip what nobody can reach:
 * content inside an `inert` subtree (a collapsed sidebar group) and the page
 * behind an open modal layer (the dialog, sheet or menu marks its siblings
 * `data-aria-hidden="true"` next to `aria-hidden`; a plain `aria-hidden` is
 * decorative text that is still drawn, so it stays checked).
 *
 * Boxes are read as drawn. A box clips only what its containing block chain
 * puts inside it: a fixed element (the skip link, parked above the screen
 * until it gets focus) is not cut by an ancestor that clips, and an absolute
 * one only by a positioned ancestor. Content past the edge of a scroll
 * container is reached by scrolling it, so a clip further up is measured
 * against the part inside the scroller. Two controls are compared after each
 * box is cut to the scroll and clip containers the other one is not inside: a
 * sidebar item scrolled under the sidebar's footer is not drawn there, and two
 * rows inside one scroller scroll together.
 */

export interface LayoutIssue {
  kind: 'sideways' | 'clipped' | 'overlap' | 'popup' | 'target' | 'tabs'
  detail: string
}

export function layoutIssues(): LayoutIssue[] {
  const issues: LayoutIssue[] = []
  const label = (el: Element): string => {
    const text = (el as HTMLElement).innerText?.trim().replace(/\s+/g, ' ').slice(0, 40)
    const aria = el.getAttribute('aria-label')
    const slot = el.getAttribute('data-slot')
    return `<${el.tagName.toLowerCase()}${slot ? ` data-slot=${slot}` : ''}> "${text || aria || ''}"`
  }
  const visible = (el: Element): boolean => {
    const r = el.getBoundingClientRect()
    if (r.width < 2 || r.height < 2) return false
    for (let e: Element | null = el; e; e = e.parentElement) {
      const s = getComputedStyle(e)
      if (s.display === 'none' || s.visibility === 'hidden' || s.opacity === '0') return false
    }
    return true
  }

  const doc = document.documentElement
  if (doc.scrollWidth > doc.clientWidth + 1) {
    issues.push({
      kind: 'sideways',
      detail: `page is ${doc.scrollWidth}px wide in a ${doc.clientWidth}px viewport`,
    })
  }

  const ownText = (el: Element) =>
    [...el.childNodes].some((n) => n.nodeType === Node.TEXT_NODE && n.textContent?.trim())
  /** Inert, or hidden behind an open modal layer: nobody can see or reach it as drawn. */
  const unreachable = (el: Element) => !!el.closest('[inert], [data-aria-hidden="true"]')
  /** Screen-reader-only: clipped to a 1 px box on purpose. */
  const srOnlyBox = (e: Element) => {
    const s = getComputedStyle(e)
    return /absolute|fixed/.test(s.position) && e.clientWidth <= 1 && e.clientHeight <= 1
  }
  /**
   * True when `el` draws text of its own: rendered text outside its
   * screen-reader-only labels.
   */
  const drawnText = (el: Element): boolean => {
    const walk = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
    for (let n = walk.nextNode(); n; n = walk.nextNode()) {
      const parent = n.parentElement
      if (!n.textContent?.trim() || !parent) continue
      if (!parent.getClientRects().length || getComputedStyle(parent).visibility !== 'visible')
        continue
      let hidden = false
      for (let p = n.parentElement; p && p !== el && !hidden; p = p.parentElement)
        hidden = srOnlyBox(p)
      if (!hidden) return true
    }
    return false
  }
  /** A box that makes itself the containing block of fixed descendants. */
  const holdsFixed = (s: CSSStyleDeclaration) =>
    s.transform !== 'none' ||
    s.perspective !== 'none' ||
    s.filter !== 'none' ||
    (s.backdropFilter ?? 'none') !== 'none' ||
    /paint|layout|strict|content/.test(s.contain) ||
    /transform|perspective|filter/.test(s.willChange)
  /**
   * The ancestors whose overflow can cut `el` off, in order: only boxes on its
   * containing block chain (a fixed element skips everything up to a box that
   * holds it, an absolute one everything up to a positioned box).
   */
  const clipChain = (el: Element) => {
    const out: { box: Element; style: CSSStyleDeclaration }[] = []
    let pos = getComputedStyle(el).position
    for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
      const s = getComputedStyle(p)
      if (pos === 'fixed' && !holdsFixed(s)) continue
      if (pos === 'absolute' && s.position === 'static' && !holdsFixed(s)) continue
      pos = s.position
      if (s.overflowX !== 'visible' || s.overflowY !== 'visible') out.push({ box: p, style: s })
    }
    return out
  }
  /** The padding box of a clip container, where its content is drawn. */
  const clipArea = (box: Element) => {
    const r = box.getBoundingClientRect()
    const left = r.left + box.clientLeft
    const top = r.top + box.clientTop
    return { left, top, right: left + box.clientWidth, bottom: top + box.clientHeight }
  }
  const fields = 'input:not([type="hidden"]), textarea, select'
  /**
   * The nearest ancestor that clips its content (overflow hidden or clip), on
   * which axes, and the part of `el` it has to hold: `el` itself, cut on each
   * axis to the scroll containers on the way up (the rest scrolls into view).
   */
  const clipper = (
    el: Element
  ): {
    box: Element
    x: boolean
    y: boolean
    r: { left: number; right: number; top: number; bottom: number }
  } | null => {
    const b = el.getBoundingClientRect()
    const r = { left: b.left, right: b.right, top: b.top, bottom: b.bottom }
    for (const { box: p, style: s } of clipChain(el)) {
      const x = /hidden|clip/.test(s.overflowX)
      const y = /hidden|clip/.test(s.overflowY)
      if ((x || y) && p.clientWidth > 1) return { box: p, x, y, r }
      const c = clipArea(p)
      if (/auto|scroll/.test(s.overflowX)) {
        r.left = Math.max(r.left, c.left)
        r.right = Math.min(r.right, c.right)
      }
      if (/auto|scroll/.test(s.overflowY)) {
        r.top = Math.max(r.top, c.top)
        r.bottom = Math.min(r.bottom, c.bottom)
      }
      // Wholly outside a scroller's view: it scrolls in, nothing is cut.
      if (r.right <= r.left || r.bottom <= r.top) return null
    }
    return null
  }
  /**
   * True when an element between `el` and `box` (or `el` itself) truncates
   * `el` with an ellipsis. An ellipsis is drawn only for the inline text of
   * the box that sets it: past a flex or grid box on the way up it never
   * reaches `el` (a table cell with `text-ellipsis` around a flex row cut
   * "Custom (C" bare on /scans).
   */
  const truncated = (el: Element, box: Element): boolean => {
    for (let p: Element | null = el; p && p !== box; p = p.parentElement) {
      const s = getComputedStyle(p)
      if (/flex|grid/.test(s.display)) return false
      if (s.textOverflow === 'ellipsis' && /hidden|clip/.test(s.overflowX)) return true
    }
    return false
  }
  const controls =
    'button, a[href], [role="button"], [role="tab"], [role="menuitem"], [data-slot="badge"]'
  /** Fixed-size controls: they hold no text, so the text checks never see them cut. */
  const fixedControls = '[role="switch"], [role="checkbox"], [role="radio"]'
  for (const el of document.body.querySelectorAll<HTMLElement>('*')) {
    if (!visible(el) || unreachable(el)) continue
    const s = getComputedStyle(el)
    const hides = /hidden|clip/.test(s.overflowX + s.overflowY)
    const truncates = s.textOverflow === 'ellipsis' || s.webkitLineClamp !== 'none'
    const srOnly = s.position === 'absolute' && el.clientWidth <= 1
    if (srOnly) continue
    const wide = el.scrollWidth > el.clientWidth + 1
    const tall = el.scrollHeight > el.clientHeight + 1
    if (el.matches(fixedControls) && wide) {
      // /scans Schedule: a box around the switch shrank and squeezed it; the
      // thumb ran past the track and was drawn as a half moon.
      issues.push({ kind: 'clipped', detail: `${label(el)} is squeezed narrower than it draws` })
    } else if (hides && !truncates && (wide || tall) && ownText(el)) {
      issues.push({ kind: 'clipped', detail: `${label(el)} cuts its text off` })
    } else if (!hides && wide && el.matches(controls) && el.innerText.trim() && drawnText(el)) {
      // The label may sit in a child (an icon and a <span>): a square button
      // holding "Override" spills it past its own box. A label only screen
      // readers get (an icon button's sr-only name) draws nothing to spill.
      issues.push({ kind: 'clipped', detail: `${label(el)} text spills out of the control` })
    } else if (ownText(el) || el.matches(fields) || el.matches(fixedControls)) {
      // Text or a field pushed past the edge of a box that clips it (a card,
      // a dialog): visible nowhere, scrollable nowhere.
      const clip = clipper(el)
      if (clip) {
        const r = clip.r
        const c = clip.box.getBoundingClientRect()
        const outX = clip.x && (r.right > c.right + 1 || r.left < c.left - 1)
        const outY = clip.y && (r.bottom > c.bottom + 1 || r.top < c.top - 1)
        // An ellipsis stands in for cut text, never for a cut control.
        if ((outX || outY) && (el.matches(fixedControls) || !truncated(el, clip.box))) {
          issues.push({ kind: 'clipped', detail: `${label(el)} is cut off by ${label(clip.box)}` })
        }
      }
    }
  }

  const vw = doc.clientWidth
  const vh = window.innerHeight
  const popups = document.body.querySelectorAll(
    '[data-slot="dropdown-menu-content"], [data-slot="dropdown-menu-sub-content"], [data-slot="popover-content"], [data-slot="select-content"]'
  )
  for (const el of popups) {
    if (!visible(el)) continue
    const r = el.getBoundingClientRect()
    const gutter = r.width >= vw - 17 ? 8 : 16
    if (r.left < gutter - 1 || r.right > vw - gutter + 1) {
      issues.push({
        kind: 'popup',
        detail: `${label(el)} spans ${Math.round(r.left)}..${Math.round(r.right)} in a ${vw}px viewport (gutter ${gutter})`,
      })
    }
  }
  for (const sheet of document.body.querySelectorAll('[data-slot="action-sheet"]')) {
    if (!visible(sheet)) continue
    const r = sheet.getBoundingClientRect()
    if (r.left < -1 || r.right > vw + 1 || r.bottom > vh + 1 || r.top < 0) {
      issues.push({ kind: 'popup', detail: `${label(sheet)} is outside the viewport` })
    }
    for (const row of sheet.querySelectorAll('[data-slot="action-sheet-row"]')) {
      if (visible(row) && row.getBoundingClientRect().height < 44 - 0.5) {
        issues.push({ kind: 'target', detail: `${label(row)} is shorter than 44px` })
      }
    }
  }

  for (const list of document.body.querySelectorAll('[role="tablist"]')) {
    const row = list.closest('[data-slot="tab-strip-frame"]')?.parentElement ?? list.parentElement
    const triggers = [
      ...list.querySelectorAll<HTMLElement>('[role="tab"]'),
      ...(row?.querySelectorAll<HTMLElement>('[data-slot="tabs-more"]') ?? []),
    ].filter(visible)
    const centres = triggers.map((t) => {
      const r = t.getBoundingClientRect()
      return r.top + r.height / 2
    })
    if (centres.length > 1 && Math.max(...centres) - Math.min(...centres) > 1) {
      issues.push({
        kind: 'tabs',
        detail: `tabs of one strip sit at different heights: ${label(triggers[0])}`,
      })
    }
    for (const t of triggers) {
      const tr = t.getBoundingClientRect()
      for (const chip of t.querySelectorAll('[data-slot="tabs-count"]')) {
        const cr = chip.getBoundingClientRect()
        if (cr.height > 0 && (cr.bottom > tr.bottom - 2 + 0.5 || cr.top < tr.top - 0.5)) {
          issues.push({ kind: 'tabs', detail: `${label(t)} count chip touches the underline` })
        }
      }
    }
  }

  const interactive = [
    ...document.body.querySelectorAll<HTMLElement>(
      'a[href], button, input:not([type="hidden"]), select, textarea, [role="button"], [role="link"], [role="checkbox"], [role="tab"], [role="switch"], [role="menuitem"]'
    ),
  ].filter((el) => visible(el) && !unreachable(el))
  const chains = new Map(interactive.map((el) => [el, clipChain(el)]))
  // Line boxes, not the bounding box: a link that wraps covers two partial
  // lines, and its bounding box would claim the whole width of both. Each box
  // is cut to the scroll and clip containers of `el` that do not also hold
  // `other`: what lies past them is not drawn next to `other`.
  const lines = new Map(
    interactive.map((el) => [
      el,
      [...el.getClientRects()].filter((r) => r.width > 2 && r.height > 2),
    ])
  )
  const near = (a: HTMLElement, b: HTMLElement) =>
    lines
      .get(a)!
      .some((ra) =>
        lines
          .get(b)!
          .some(
            (rb) =>
              Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left) > 2 &&
              Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top) > 2
          )
      )
  const boxes = (el: HTMLElement, other: HTMLElement) => {
    const cuts = chains
      .get(el)!
      .filter(({ box }) => !box.contains(other))
      .map(({ box, style }) => ({
        area: clipArea(box),
        x: style.overflowX !== 'visible',
        y: style.overflowY !== 'visible',
      }))
    return lines
      .get(el)!
      .map((r) => {
        let { left, right, top, bottom } = r
        for (const { area, x, y } of cuts) {
          if (x) {
            left = Math.max(left, area.left)
            right = Math.min(right, area.right)
          }
          if (y) {
            top = Math.max(top, area.top)
            bottom = Math.min(bottom, area.bottom)
          }
        }
        return new DOMRect(left, top, right - left, bottom - top)
      })
      .filter((r) => r.width > 2 && r.height > 2)
  }
  const inside = (r: DOMRect, outer: DOMRect) =>
    r.left >= outer.left - 1 &&
    r.right <= outer.right + 1 &&
    r.top >= outer.top - 1 &&
    r.bottom <= outer.bottom + 1
  const field = (el: Element) => el.matches('input, textarea, select')
  for (let i = 0; i < interactive.length; i++) {
    const a = interactive[i]
    for (let j = i + 1; j < interactive.length; j++) {
      const b = interactive[j]
      if (a.contains(b) || b.contains(a) || !near(a, b)) continue
      const hit = boxes(a, b).some((ra) =>
        boxes(b, a).some((rb) => {
          const w = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left)
          const h = Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top)
          if (w <= 2 || h <= 2) return false
          // A button placed inside a field (show password, clear) is an adornment.
          if (field(a) && inside(rb, ra)) return false
          if (field(b) && inside(ra, rb)) return false
          return true
        })
      )
      if (hit) issues.push({ kind: 'overlap', detail: `${label(a)} overlaps ${label(b)}` })
    }
  }
  return issues
}
