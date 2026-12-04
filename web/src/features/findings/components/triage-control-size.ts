/**
 * The size of a finding's triage controls (status, severity), decided here
 * once for every caller.
 *
 * - `sm` (default) is the kit's small button with nothing added: the same
 *   height and text as the Assign control and the actions beside it, so a
 *   header row or a properties row reads as one set of controls.
 * - `default` is the kit's regular button.
 * - `compact` is the chip of a table cell (a task's findings), where the
 *   control sets the column width: 12 px text, tight padding.
 */

export type TriageControlSize = 'sm' | 'default' | 'compact'

/** The kit Button size a triage control renders with. */
export function triageButtonSize(size: TriageControlSize): 'sm' | 'default' {
  return size === 'default' ? 'default' : 'sm'
}

/** The classes a size adds on top of the kit Button: only the table chip has any. */
export function triageControlClass(size: TriageControlSize): string | undefined {
  return size === 'compact' ? 'h-7 min-h-[32px] px-2 text-xs' : undefined
}
