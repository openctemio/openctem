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
 *   tooLong     a field alone on its line longer than 60rem, or one of a pair
 *               longer than 70rem (only on a 2560 px window): a form that wide
 *               pairs its fields or sets the label beside the control. Not a
 *               Markdown editor: a page of text to write, its card owns the width
 *
 * Left out, each with its reason:
 *   - a value that is short on purpose: a number, a date, a time, a colour
 *     drawn at most 16rem wide, or a control that says so with an explicit
 *     size (`w-field-short`). Wider, it is a field like the others;
 *   - a filter or search row (a toolbar, a list's search): its controls are
 *     as wide as their words and stand together at the start;
 *   - a field in a table or a grid of cells: its column owns the width;
 *   - a page's own exceptions, FIELD_EDGE_EXCEPTIONS below.
 */
export interface FieldEdges {
  endGap: string[]
  controlGap: string[]
  tooLong: string[]
}

/** px: `--line-max` (60rem) alone on a line, 70rem for one of a pair. */
const LONGEST_FIELD = { alone: 960, paired: 1120 }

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
    ([scope, OWNER, LONGEST]) => {
      const out = { endGap: [] as string[], controlGap: [] as string[], tooLong: [] as string[] }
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
      const framed = (e: Element) => {
        const s = getComputedStyle(e)
        return ['top', 'right', 'bottom', 'left'].every(
          (k) => s.getPropertyValue(`border-${k}-width`) !== '0px'
        )
      }
      const FIELD =
        'input:not([type=hidden],[type=checkbox],[type=radio],[type=range],[type=file]),select,textarea,[role=combobox]'
      const SHORT =
        '[type=number],[type=date],[type=time],[type=month],[type=datetime-local],[type=color],[inputmode=numeric],[class*=w-field-short]'
      const NOT_A_FORM =
        'table,[role=table],[role=grid],[role=search],[role=toolbar],[data-slot=list-toolbar],[data-slot=page-header],[data-slot=pagination],.react-flow'
      // A label counts (the field beside may hold its value as text); it stands
      // on the line above the field.
      const LABEL_LINE = 28
      const CONTENT = `${FIELD},label,button,[role=switch],[role=checkbox],[role=radio],img,svg`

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
          // A frame drawn round one field (a list of chips with an input) is the field.
          if (p.childElementCount > 1 || framed(p)) box = p
        }
        // A wrapper as wide as its column says nothing about the field: take
        // the parts' own end.
        const parts =
          box === f || framed(box) ? [box] : Array.from(box.querySelectorAll('*')).filter(shown)
        const rects = parts.map((x) => x.getBoundingClientRect())
        return {
          el: box,
          left: Math.min(...rects.map((r) => r.left)),
          right: Math.max(...rects.map((r) => r.right)),
          top: Math.min(...rects.map((r) => r.top)),
          bottom: Math.max(...rects.map((r) => r.bottom)),
        }
      }

      // The nearest container, or a framed box drawn inside it.
      const ownerOf = (el: Element) => {
        for (let p = el.parentElement; p && p !== root; p = p.parentElement) {
          if (p.matches(OWNER) || framed(p)) return p
        }
        return root
      }

      const seen = new Set<Element>()
      for (const f of Array.from(root.querySelectorAll(FIELD))) {
        if (!shown(f) || f.closest(NOT_A_FORM)) continue
        if (f.closest(SHORT) && f.getBoundingClientRect().width <= 256) continue
        const box = boxOf(f)
        if (seen.has(box.el)) continue
        seen.add(box.el)
        const owner = ownerOf(box.el)
        const edge = content(owner)
        // Padded wrappers between the two that are as wide as the container
        // (a padded row of a card) move the edge in with their padding.
        const between: Element[] = []
        for (
          let p = box.el === f || framed(box.el) ? box.el.parentElement : box.el;
          p && p !== owner;
          p = p.parentElement
        )
          between.unshift(p)
        for (const p of between)
          if (Math.abs(p.getBoundingClientRect().right - edge.right) <= 2)
            edge.right = Math.min(edge.right, content(p).right)
        const gap = edge.right - box.right
        // Something after it on the same line (the other half of a row)?
        const beside = (toTheEnd: boolean) =>
          Array.from(owner.querySelectorAll(CONTENT)).some((c) => {
            if (box.el.contains(c) || !shown(c)) return false
            const r = c.getBoundingClientRect()
            return (
              (r.left >= box.right - 1 || (!toTheEnd && r.right <= box.left + 1)) &&
              r.top < box.bottom - 2 &&
              r.bottom > box.top + (c.matches('label') ? -LABEL_LINE : 2)
            )
          })
        const length = Math.round((framed(box.el) ? box.el : f).getBoundingClientRect().width)
        const longest = beside(false) ? LONGEST.paired : LONGEST.alone
        if (length > longest + 2 && !f.closest('[data-testid=markdown-editor]'))
          out.tooLong.push(`"${nameOf(f)}" is ${length} px long`)
        if (gap <= 2 || beside(true)) continue
        out.endGap.push(
          `"${nameOf(f)}" ends ${Math.round(gap)} px before its ${owner.getAttribute('data-slot') ?? owner.tagName.toLowerCase()} (${Math.round(box.right - edge.left)} of ${Math.round(edge.right - edge.left)} px)`
        )
      }

      for (const row of Array.from(root.querySelectorAll('[data-slot=settings-row]'))) {
        const control = row.children[row.childElementCount - 1]
        if (row.childElementCount < 2 || !shown(row) || control.querySelector(SHORT)) continue
        // A value shown as text starts with the fields above and below it.
        const parts = Array.from(control.querySelectorAll('*')).filter(shown)
        if (!parts.some((p) => p.matches(`${FIELD},button,a[data-slot=button],[role=switch]`)))
          continue
        // Under its text (a phone, the logo's buttons), not beside it.
        if (control.getBoundingClientRect().top >= row.children[0].getBoundingClientRect().bottom)
          continue
        const gap =
          content(row).right - Math.max(...parts.map((p) => p.getBoundingClientRect().right))
        if (gap > 2)
          out.controlGap.push(
            `the control of "${(row.children[0].textContent ?? '').trim().slice(0, 40)}" ends ${Math.round(gap)} px before its row`
          )
      }
      return out
    },
    [scope, OWNER, LONGEST_FIELD] as const
  )
}
