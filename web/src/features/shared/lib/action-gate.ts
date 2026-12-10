/**
 * "Can this action run now, and if not, why": the one answer every control
 * that starts something shows before it is pressed.
 *
 * A control that the server will refuse (no permission, no connected
 * integration, no sensor with the tool, a scan waiting for approval) must not
 * be offered as if it worked and fail after the confirm with the server's
 * words. Each place builds an ActionGate from what the console already knows
 * (the route's own gate, a connected tracker, the sensors' reported tools, the
 * scan's approval state) and hands it to the control, which shows it disabled
 * with the reason in plain words (GatedButton, or `disabled` plus
 * `disabledReason` on a menu item). The server stays the authority; this only
 * stops an offer that can only fail. A refusal that still arrives is worded by
 * `errors.<CODE>` in the dictionaries.
 *
 * A scan is the exception to "disable": a scan can always be created, so a
 * missing sensor or an unopened window never blocks Save; it blocks only the
 * start, and the control then saves without running and says so.
 */

export interface ActionGate {
  allowed: boolean
  /** Why the action is unavailable, one plain sentence (empty when allowed). */
  reason: string
  /** Where the person can fix it (Connect Jira: the ticketing settings). */
  href?: string
  hrefLabel?: string
}

export const OPEN_GATE: ActionGate = { allowed: true, reason: '' }

export function refuse(reason: string, fix?: { href: string; label: string }): ActionGate {
  return { allowed: false, reason, href: fix?.href, hrefLabel: fix?.label }
}

/** The first refusal among the gates, else open. Unknown (null) gates are open. */
export function firstRefusal(...gates: (ActionGate | null | undefined)[]): ActionGate {
  for (const g of gates) if (g && !g.allowed) return g
  return OPEN_GATE
}
