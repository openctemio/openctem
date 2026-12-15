'use client'

/**
 * Can Component
 *
 * Declarative component for permission-based rendering.
 * Supports two modes:
 * - 'hide' (default): Completely hides content if user lacks permission
 * - 'disable': Shows content but disabled with tooltip explaining why
 *
 * @example
 * ```tsx
 * // Hide mode (default) - completely hides if no permission
 * <Can permission="assets:write">
 *   <CreateAssetButton />
 * </Can>
 *
 * // Disable mode - shows disabled button with tooltip
 * <Can permission="assets:delete" mode="disable">
 *   <DeleteButton />
 * </Can>
 *
 * // Custom tooltip message
 * <Can permission="billing:manage" mode="disable" disabledTooltip="Contact admin for billing access">
 *   <BillingSettings />
 * </Can>
 *
 * // Multiple permissions (any)
 * <Can permission={['assets:write', 'projects:write']}>
 *   <WriteToolbar />
 * </Can>
 *
 * // With fallback (hide mode only)
 * <Can permission="assets:delete" fallback={<DisabledButton />}>
 *   <DeleteButton />
 * </Can>
 * ```
 */

import { type ReactNode, type ReactElement, cloneElement, isValidElement, Children } from 'react'
import { usePermissions } from './hooks'
import { type PermissionString, type RoleString } from './constants'
import { type ApiRouteKey, passesRouteGate, routeGate } from './can-mutate'
import { routeRefusal } from './route-refusal'
import { describePermissionDenied, type Translate } from '@/lib/api/permission-denied'
import { useTranslation } from '@/context/i18n-provider'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

// ============================================
// TYPES
// ============================================

type PermissionMode = 'hide' | 'disable'

interface CanBaseProps {
  /**
   * Permission(s) required to render children.
   * If array, user needs ANY of the permissions (OR logic).
   */
  permission?: PermissionString | string | (PermissionString | string)[]

  /**
   * Mutating API route(s) the control calls, as keyed in
   * src/config/api-route-permissions.json (generated from the API route
   * table). The control shows only when the caller passes every route's
   * gate: permissions and role, exactly as the API checks them. Prefer this
   * over `permission` for buttons that write.
   */
  route?: ApiRouteKey | ApiRouteKey[]

  /**
   * If true, user needs ALL permissions (AND logic).
   * Only applies when permission is an array.
   * @default false
   */
  requireAll?: boolean

  /**
   * Minimum role required IN ADDITION to the permission(s).
   * Uses the role hierarchy: viewer < member < admin < owner.
   * Use this when the backend enforces a role gate (e.g. RequireTeamAdmin)
   * that a custom role's permission grant alone does not satisfy — otherwise
   * the control renders live but every action 403s.
   * @default undefined (no role requirement)
   */
  minRole?: RoleString | string

  /**
   * Content to render when user has permission
   */
  children: ReactNode
}

interface CanHideModeProps extends CanBaseProps {
  /**
   * Mode: 'hide' completely removes content, 'disable' shows disabled with tooltip
   * @default 'hide'
   */
  mode?: 'hide'

  /**
   * Content to render when user lacks permission (only for hide mode)
   * @default null
   */
  fallback?: ReactNode

  /** Not used in hide mode */
  disabledTooltip?: never
}

interface CanDisableModeProps extends CanBaseProps {
  /**
   * Mode: 'hide' completely removes content, 'disable' shows disabled with tooltip
   */
  mode: 'disable'

  /**
   * Custom tooltip message when disabled.
   * If not provided, auto-generates from permission name.
   */
  disabledTooltip?: string

  /** Not used in disable mode */
  fallback?: never
}

type CanProps = CanHideModeProps | CanDisableModeProps

// ============================================
// HELPER: Check if element can be disabled
// ============================================

function isDisableableElement(element: ReactElement): boolean {
  // Check if it's a native HTML element that supports disabled
  if (typeof element.type === 'string') {
    return ['button', 'input', 'select', 'textarea', 'fieldset'].includes(element.type)
  }
  // For custom components, we assume they accept disabled prop
  return true
}

// ============================================
// HELPER: Why the control is off
// ============================================

/**
 * The sentence under a control disabled for a missing permission: the same
 * one the API's 403 carries (`describePermissionDenied`), so a permission has
 * one name before the click and after it, in the person's language, with who
 * holds it and whom to ask.
 */
export function missingPermissionReason(
  permission: PermissionString | string | (PermissionString | string)[] | undefined,
  requireAll: boolean,
  held: readonly string[],
  t: Translate
): string {
  const forbidden = t('errors.FORBIDDEN', 'You do not have permission to do this.')
  if (permission === undefined) return forbidden
  if (!Array.isArray(permission)) {
    return describePermissionDenied({ missing_permissions: [permission] }, t) ?? forbidden
  }
  if (!requireAll) return describePermissionDenied({ any_of: permission }, t) ?? forbidden
  const missing = permission.filter((p) => !held.includes(p))
  return (
    describePermissionDenied({ missing_permissions: missing.length ? missing : permission }, t) ??
    forbidden
  )
}

// ============================================
// DISABLED WRAPPER COMPONENT
// ============================================

interface DisabledWrapperProps {
  children: ReactNode
  tooltip: string
}

function DisabledWrapper({ children, tooltip }: DisabledWrapperProps) {
  // Block all click events to prevent navigation on disabled Links
  const handleClick = (e: React.MouseEvent) => {
    e.preventDefault()
    e.stopPropagation()
  }

  // Clone children and add disabled props
  const disabledChildren = Children.map(children, (child) => {
    if (!isValidElement(child)) return child

    const childElement = child as ReactElement<{
      disabled?: boolean
      'aria-disabled'?: boolean
      className?: string
      style?: React.CSSProperties
      onClick?: (e: React.MouseEvent) => void
    }>

    if (isDisableableElement(childElement)) {
      return cloneElement(childElement, {
        disabled: true,
        'aria-disabled': true,
        onClick: handleClick, // Block click on the element itself
        className: `${childElement.props.className || ''} opacity-50 cursor-not-allowed`.trim(),
      })
    }

    // For non-disableable elements, just add visual styling and block clicks
    return cloneElement(childElement, {
      'aria-disabled': true,
      onClick: handleClick, // Block click on the element itself
      className: `${childElement.props.className || ''} opacity-50 cursor-not-allowed`.trim(),
    })
  })

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* Wrapper div blocks clicks and shows tooltip */}
        {/* Using w-full to maintain full-width buttons layout when disabled */}
        {/* a11y-ok: blocks clicks on a disabled control, opens nothing */}
        <div
          className="w-full"
          onClick={handleClick}
          onMouseDown={handleClick}
          role="button"
          aria-disabled="true"
          tabIndex={-1}
        >
          {disabledChildren}
        </div>
      </TooltipTrigger>
      <TooltipContent>
        <p>{tooltip}</p>
      </TooltipContent>
    </Tooltip>
  )
}

// ============================================
// MAIN COMPONENT
// ============================================

/**
 * Permission-based conditional rendering component
 */
export function Can(props: CanProps): ReactNode {
  const { permission, route, requireAll = false, minRole, children, mode = 'hide' } = props
  const { permissions, can, canAny, canAll, isAtLeast, isLoading, tenantRole } = usePermissions()
  const { t } = useTranslation()

  // While permissions are loading, hide content by default
  // Exception: owner/admin bypass (they always have access)
  const isOwnerOrAdmin = tenantRole === 'owner' || tenantRole === 'admin'
  if (isLoading && !isOwnerOrAdmin) {
    // For disable mode, show disabled state while loading
    if (mode === 'disable') {
      const tooltip = t('common.access.checking', 'Checking what you may do here.')
      return <DisabledWrapper tooltip={tooltip}>{children}</DisabledWrapper>
    }
    // For hide mode, don't render anything while loading
    return (props as CanHideModeProps).fallback ?? null
  }

  // Check permission
  let hasPermission = true
  let routeReason: string | null = null
  if (Array.isArray(permission)) {
    hasPermission = requireAll ? canAll(...permission) : canAny(...permission)
  } else if (permission !== undefined) {
    hasPermission = can(permission)
  }
  if (route !== undefined) {
    const routes = Array.isArray(route) ? route : [route]
    const refused = routes.find((r) => !passesRouteGate(routeGate(r), permissions, tenantRole))
    if (refused) {
      // Only when the permission check itself passed: otherwise that one is named.
      if (hasPermission) {
        routeReason = routeRefusal(routeGate(refused), permissions, tenantRole, t)
      }
      hasPermission = false
    }
  }

  // A minRole requirement is ANDed with the permission check — the backend
  // enforces both, so the control must too.
  const meetsRole = !minRole || isAtLeast(minRole as RoleString)
  const isAllowed = hasPermission && meetsRole

  // Has access - render children normally
  if (isAllowed) {
    return children
  }

  // No access - handle based on mode
  if (mode === 'disable') {
    const roleTooltip =
      hasPermission && !meetsRole
        ? (describePermissionDenied({ required_role: String(minRole) }, t) ?? undefined)
        : undefined
    const tooltip =
      (props as CanDisableModeProps).disabledTooltip ||
      roleTooltip ||
      routeReason ||
      missingPermissionReason(permission, requireAll, permissions, t)
    return <DisabledWrapper tooltip={tooltip}>{children}</DisabledWrapper>
  }

  // Hide mode - render fallback or null
  return (props as CanHideModeProps).fallback ?? null
}

// ============================================
// CANNOT COMPONENT
// ============================================

/**
 * Cannot Component - Inverse of Can
 * Renders children only if user does NOT have the permission
 *
 * @example
 * ```tsx
 * <Cannot permission="assets:write">
 *   <ReadOnlyBanner />
 * </Cannot>
 * ```
 */
interface CannotProps {
  permission: PermissionString | string | (PermissionString | string)[]
  requireAll?: boolean
  children: ReactNode
  fallback?: ReactNode
}

export function Cannot({
  permission,
  requireAll = false,
  children,
  fallback = null,
}: CannotProps): ReactNode {
  const { can, canAny, canAll } = usePermissions()

  let hasPermission: boolean

  if (Array.isArray(permission)) {
    hasPermission = requireAll ? canAll(...permission) : canAny(...permission)
  } else {
    hasPermission = can(permission)
  }

  return hasPermission ? fallback : children
}

// ============================================
// EXPORTS
// ============================================

export type { CanProps, CannotProps, PermissionMode }
