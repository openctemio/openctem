import type { Page } from '@playwright/test'

/**
 * Field edges (server/docs/specs/fields-fill-their-column.md): the container
 * owns the two edges, so inside one section, card, dialog or form every field
 * starts and ends where the container does.
 *
 *   endGap      a field with nothing after it on its line that stops more
 *               than 2 px before the container's end: a field with a cap of
 *               its own, or a field grid with an empty column at its end.
 *               A line reads `"Website" ends 497 px before its section
 *               (607 of 1104 px)`
 *   controlGap  a settings row whose control (a switch, a button, a select)
 *               stops before the row's end: beside one that reaches it, the
 *               two do not line up
 *
 * Left out, each with its reason:
 *   - a value that is short on purpose: a number, a date, a time, a colour,
 *     or a control that says so with an explicit size (`w-field-short`);
 *   - a filter or search row (a toolbar, a list's search): its controls are
 *     as wide as their words and stand together at the start;
 *   - a field in a table or a grid of cells: its column owns the width;
 *   - a page's own exceptions, FIELD_EDGE_EXCEPTIONS below.
 */
export interface FieldEdges {
  endGap: string[]
  controlGap: string[]
}

/** Containers that own the edges of the fields in them. */
const OWNER = [
  '[data-slot=settings-section-body]',
  '[data-slot=settings-group]',
  '[data-slot=form-section]',
  '[data-slot=form-stack]',
  '[data-slot=card-content]',
  '[data-slot=dialog-body]',
  '[data-slot=sheet-body]',
  '[data-slot=drawer-body]',
  '[role=dialog]',
  'fieldset',
  '[data-slot=page-stack]',
].join(',')

/**
 * `route` -> field names (as the check prints them) that may stop early, with
 * the reason. Empty: a new entry needs a reason a reader can check.
 */
export const FIELD_EDGE_EXCEPTIONS: Record<string, { field: string; reason: string }[]> = {}

export async function findFieldEdges(page: Page, scope = 'main'): Promise<FieldEdges> {
  return page.evaluate(
    ([scope, OWNER]) => {
      const out = { endGap: [] as string[], controlGap: [] as string[] }
      const root = document.querySelector(scope)
      if (!root) return out
      const shown = (e: Element) => {
        const r = e.getBoundingClientRect()
        return (
          r.width > 1 &&
          r.height > 1 &&
          e.checkVisibility({ opacityProperty: true, visibilityProperty: true })
        )
      }
      const content = (e: Element) => {
        const r = e.getBoundingClientRect()
        const s = getComputedStyle(e)
        return {
          left: r.left + parseFloat(s.borderLeftWidth) + parseFloat(s.paddingLeft),
          right: r.right - parseFloat(s.borderRightWidth) - parseFloat(s.paddingRight),
        }
      }
      const FIELD =
        'input:not([type=hidden],[type=checkbox],[type=radio],[type=range],[type=file]),select,textarea,[role=combobox]'
      const SHORT =
        '[type=number],[type=date],[type=time],[type=month],[type=datetime-local],[type=color],[inputmode=numeric],[class*=w-field-short]'
      const NOT_A_FORM =
        'table,[role=table],[role=grid],[role=search],[role=toolbar],[data-slot=list-toolbar],[data-slot=page-header],[data-slot=pagination],.react-flow'
      const CONTENT = `${FIELD},button,[role=switch],[role=checkbox],[role=radio],img,svg`

      const nameOf = (f: Element) =>
        (
          f.getAttribute('aria-label') ||
          (f.id && document.querySelector(`label[for="${CSS.escape(f.id)}"]`)?.textContent) ||
          f.getAttribute('placeholder') ||
          f.textContent ||
          f.tagName
        )
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 40)

      // The box a reader sees: the field with what is drawn on it (a prefix,
      // a Show value or Browse button), never past its label or its help.
      const boxOf = (f: Element) => {
        let box = f
        for (let p = f.parentElement; p && p !== root; p = p.parentElement) {
          if (p.matches(OWNER) || p.querySelector('label,p,legend')) break
          if (p.querySelectorAll(FIELD).length > 1) break
          if (p.childElementCount > 1) box = p
        }
        // A wrapper as wide as its column says nothing about the field: take
        // the parts' own end.
        const parts = box === f ? [f] : Array.from(box.querySelectorAll('*')).filter(shown)
        const rects = parts.map((x) => x.getBoundingClientRect())
        return {
          el: box,
          right: Math.max(...rects.map((r) => r.right)),
          top: Math.min(...rects.map((r) => r.top)),
          bottom: Math.max(...rects.map((r) => r.bottom)),
        }
      }

      // The nearest container, or a framed box drawn inside it.
      const ownerOf = (el: Element) => {
        for (let p = el.parentElement; p && p !== root; p = p.parentElement) {
          const s = getComputedStyle(p)
          const framed = ['Top', 'Right', 'Bottom', 'Left'].every(
            (k) => s.getPropertyValue(`border-${k.toLowerCase()}-width`) !== '0px'
          )
          if (p.matches(OWNER) || framed) return p
        }
        return root
      }

      const seen = new Set<Element>()
      for (const f of Array.from(root.querySelectorAll(FIELD))) {
        if (!shown(f) || f.matches(SHORT) || f.closest(SHORT) || f.closest(NOT_A_FORM)) continue
        const box = boxOf(f)
        if (seen.has(box.el)) continue
        seen.add(box.el)
        const owner = ownerOf(box.el)
        const edge = content(owner)
        // Padded wrappers between the two that are as wide as the container
        // (a padded row of a card) move the edge in with their padding.
        const between: Element[] = []
        for (let p = box.el.parentElement; p && p !== owner; p = p.parentElement) between.unshift(p)
        for (const p of between)
          if (Math.abs(p.getBoundingClientRect().right - edge.right) <= 2)
            edge.right = Math.min(edge.right, content(p).right)
        const gap = edge.right - box.right
        if (gap <= 2) continue
        // Something after it on the same line (the other half of a row)?
        const after = Array.from(owner.querySelectorAll(CONTENT)).some((c) => {
          if (box.el.contains(c) || !shown(c)) return false
          const r = c.getBoundingClientRect()
          return r.left >= box.right - 1 && r.top < box.bottom - 2 && r.bottom > box.top + 2
        })
        if (after) continue
        out.endGap.push(
          `"${nameOf(f)}" ends ${Math.round(gap)} px before its ${owner.getAttribute('data-slot') ?? owner.tagName.toLowerCase()} (${Math.round(box.right - edge.left)} of ${Math.round(edge.right - edge.left)} px)`
        )
      }

      for (const row of Array.from(root.querySelectorAll('[data-slot=settings-row]'))) {
        const control = row.children[row.childElementCount - 1]
        if (row.childElementCount < 2 || !shown(row) || control.querySelector(SHORT)) continue
        const parts = Array.from(control.querySelectorAll('*')).filter(shown)
        if (!parts.length) continue
        const gap =
          content(row).right - Math.max(...parts.map((p) => p.getBoundingClientRect().right))
        if (gap > 2)
          out.controlGap.push(
            `the control of "${(row.children[0].textContent ?? '').trim().slice(0, 40)}" ends ${Math.round(gap)} px before its row`
          )
      }
      return out
    },
    [scope, OWNER] as const
  )
}
