'use client'

import * as React from 'react'
import { Button } from '@/components/ui/button'
import { GatedButton } from './gated-button'

/**
 * One filled button per screen. An empty state's action is filled only when
 * no other filled button is shown on the screen (the page's main action in its
 * header, most often); otherwise it is drawn as an outline button. A page
 * whose header has no main action in that state keeps the empty state's
 * action filled, so the screen still has one obvious next step.
 *
 * The check runs before paint and again when the page around it changes
 * (a header action that appears once permissions load). It reaches kit
 * `Button`s and `GatedButton`s written in the action's own tree (directly or
 * inside wrappers such as `Can`); a filled button it cannot reach is reported by a warning
 * outside production builds.
 */

const FILLED_SELECTOR =
  '[data-slot=button][data-variant=default],[data-slot=button][data-variant=signal]'

/** Drawn and at least partly on the screen. */
function shownOnScreen(el: Element): boolean {
  if (el.getClientRects().length === 0) return false
  if (el.closest('[aria-hidden=true],[inert],[hidden]')) return false
  const box = el.getBoundingClientRect()
  return box.height > 0 && box.bottom > 0 && box.top < window.innerHeight
}

/** The filled buttons shown on the screen, outside `root` when given. */
export function shownFilledButtons(doc: Document, root?: Element): HTMLElement[] {
  return Array.from(doc.querySelectorAll<HTMLElement>(FILLED_SELECTOR)).filter(
    (el) => !(root && root.contains(el)) && shownOnScreen(el)
  )
}

function isFilledVariant(variant: unknown): boolean {
  return variant === undefined || variant === null || variant === 'default' || variant === 'signal'
}

/**
 * The action tree, with every filled kit Button drawn as an outline one while
 * `subdued`. The tree has the same shape and the same keys in both looks:
 * only a button's `variant` differs. A different shape would make React mount
 * the action again and lose its state, for example a dialog it just opened.
 */
function draw(node: React.ReactNode, subdued: boolean): React.ReactNode {
  // One child stays one child: an `asChild` trigger takes exactly one, and a
  // component may read its text or its render function.
  if (React.isValidElement<DrawnProps>(node)) return drawElement(node, subdued)
  if (!Array.isArray(node)) return node
  return React.Children.map(node, (child) =>
    React.isValidElement<DrawnProps>(child) ? drawElement(child, subdued) : child
  )
}

type DrawnProps = { variant?: unknown; children?: React.ReactNode }

function drawElement(element: React.ReactElement<DrawnProps>, subdued: boolean): React.ReactNode {
  if (element.type === Button || element.type === GatedButton) {
    return subdued && isFilledVariant(element.props.variant)
      ? React.cloneElement(element, { variant: 'outline' })
      : element
  }
  const inner = element.props.children
  if (inner === undefined) return element
  return React.cloneElement(element, undefined, draw(inner, subdued))
}

export function OneFilledAction({ children, ...props }: React.ComponentProps<'div'>) {
  const ref = React.useRef<HTMLDivElement>(null)
  const [subdued, setSubdued] = React.useState(false)

  React.useLayoutEffect(() => {
    const root = ref.current
    if (!root) return
    const check = () => setSubdued(shownFilledButtons(document, root).length > 0)
    check()
    const observer = new MutationObserver(check)
    observer.observe(document.body, {
      subtree: true,
      childList: true,
      attributes: true,
      attributeFilter: ['data-variant', 'hidden', 'aria-hidden'],
    })
    return () => observer.disconnect()
  }, [])

  React.useEffect(() => {
    if (process.env.NODE_ENV === 'production' || !subdued) return
    const root = ref.current
    if (!root) return
    const own = shownFilledButtons(document).filter((el) => root.contains(el))
    if (own.length > 0) {
      console.warn(
        `One filled button per screen: this empty state still shows a filled action (${own
          .map((el) => JSON.stringify(el.textContent?.trim() ?? ''))
          .join(
            ', '
          )}) beside another filled button. Pass a kit Button in its action tree so it is drawn as an outline button.`
      )
    }
  }, [subdued])

  return (
    <div ref={ref} {...props}>
      {draw(children, subdued)}
    </div>
  )
}
