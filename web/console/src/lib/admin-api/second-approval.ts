/** The code of a refusal that another platform owner can lift by approving. */
export const SECOND_APPROVAL_REQUIRED = 'SECOND_APPROVAL_REQUIRED'

/**
 * Whether an action was refused only because another platform owner must
 * approve it first. The console's approval dialog is already open then and says
 * so: the form that started the action closes its own confirmation and shows no
 * error, because nothing went wrong.
 */
export function isSecondApprovalNeeded(err: unknown): boolean {
  return (
    typeof err === 'object' &&
    err !== null &&
    (err as { code?: unknown }).code === SECOND_APPROVAL_REQUIRED
  )
}
