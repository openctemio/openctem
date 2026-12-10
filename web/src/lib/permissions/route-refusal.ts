/**
 * Why a caller may not call a mutating route, from the route's own gate (the
 * generated api-route-permissions table): the same sentence the API's 403
 * carries (`describePermissionDenied`), so a control disabled before the click
 * and a refusal after it read alike. Null when the caller passes the gate.
 */
import {
  describePermissionDenied,
  type PermissionDeniedDetails,
  type Translate,
} from '@/lib/api/permission-denied'
import { passesRouteGate, type RouteGate } from './route-gate'

/** The refusal details of a gate the caller does not pass. */
function refusalDetails(gate: RouteGate, permissions: readonly string[]): PermissionDeniedDetails {
  const missing = (gate.permissions ?? []).filter((p) => !permissions.includes(p))
  if (missing.length > 0) return { missing_permissions: missing }
  const unmet = (gate.any_of ?? []).find((group) => !group.some((p) => permissions.includes(p)))
  if (unmet) return { any_of: unmet }
  return gate.min_role ? { required_role: gate.min_role } : {}
}

export function routeRefusal(
  gate: RouteGate,
  permissions: readonly string[],
  role: string | undefined,
  t: Translate
): string | null {
  if (passesRouteGate(gate, permissions, role)) return null
  return (
    describePermissionDenied(refusalDetails(gate, permissions), t) ??
    t('errors.FORBIDDEN', 'You do not have permission to do this.')
  )
}
