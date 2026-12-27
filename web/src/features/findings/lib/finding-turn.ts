/** Who a finding can wait for, in the order the filter lists them. */
export const FINDING_TURNS = ['check', 'fix', 'approver', 'platform'] as const
export type FindingTurn = (typeof FINDING_TURNS)[number]

/** `none` (nobody's turn) and any value this version does not know are not one. */
export function isFindingTurn(value: string | undefined): value is FindingTurn {
  return (FINDING_TURNS as readonly string[]).includes(value ?? '')
}
