/**
 * The one colour map for SLA states (on track, warning, overdue, exceeded, not
 * applicable). Only a late finding is filled (pale red); due soon is warning
 * text and the rest secondary text. They are state, not severity or priority,
 * and the value always carries its text.
 */

export type SlaState = 'on_track' | 'warning' | 'overdue' | 'exceeded' | 'not_applicable'

export const SLA_STATE_CLASS: Record<SlaState, string> = {
  on_track: 'border-transparent text-muted-foreground',
  warning: 'border-transparent text-warning',
  overdue: 'border-transparent bg-tone-danger-bg text-tone-danger-fg',
  exceeded: 'border-transparent bg-tone-danger-bg text-tone-danger-fg font-semibold',
  not_applicable: 'border-transparent text-muted-foreground',
}

/** The class of a state value from the API; unknown values read as not applicable. */
export function slaStateClass(status: string | null | undefined): string {
  const key = (status ?? '').toLowerCase() as SlaState
  return SLA_STATE_CLASS[key] ?? SLA_STATE_CLASS.not_applicable
}
