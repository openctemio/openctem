/**
 * Platform admin console types (RFC-022). The console talks only to
 * /api/v1/admin/* through its own proxy; nothing here is tenant-scoped.
 */

import type { SetupLinkOutcome } from '@/features/shared/components/one-time-setup-link'
import type { AIAuthority } from '@/lib/ai-connection'
import { roleNameParts } from './lib/role-name'

export type AdminRole = 'super_admin' | 'ops_admin' | 'readonly'

export interface AdminIdentity {
  id: string
  email: string
  name: string
  role: AdminRole
  /** How this console session was opened. */
  auth_method?: 'password' | 'idp'
  /** Emergency-access (break-glass) administrator: every sign-in is alerted. */
  is_break_glass?: boolean
  /** The session may only change the temporary password. */
  password_change_required?: boolean
  /** The console requires security keys: only the enrollment page works until they are registered. */
  factor_enrollment_required?: boolean
  /** The administrator's own role: the most the session may elevate to. `role` is what it acts as now. */
  max_role?: AdminRole
  /** When the session's elevation ends (absent: not elevated). */
  elevated_until?: string
  /** The platform role the session is elevated as (absent: not elevated). */
  elevated_as?: string
  /** Until when requests that ride the step-up window need no code (validate only; absent: closed). */
  step_up_until?: string
  /** Platform roles held (RFC-134). */
  roles?: string[]
  /** Platform permissions the session acts with now. */
  permissions?: string[]
  /** Everything the roles grant: the most an elevation reaches. */
  max_permissions?: string[]
  /** Other owners' requests that wait for this administrator's approval (validate only; absent: none). */
  approvals_waiting?: number
  /** The session's CSRF token (sign-in and validate only); kept in memory by admin-client. */
  csrf_token?: string
}

/** A second factor a sign-in may use, in the API's order of preference. */
export type AdminSignInMethod = 'webauthn' | 'totp' | 'recovery_code'

export type AdminLoginStatus = 'mfa_required' | 'mfa_enrollment_required'

/** Outcome of the identity-provider callback. */
export interface AdminIdPCallbackResult {
  /** signed_in: the IdP's MFA was trusted and the console session is open. */
  status: AdminLoginStatus | 'signed_in'
  otpauth_uri?: string
  secret?: string
  /** A promoted administrator's first setup also needs their account's code. */
  account_code_required?: boolean
  admin?: AdminIdentity
}

/** What the console sign-in page may know about the administrators' IdP. */
export interface AdminIdPInfo {
  enabled: boolean
  display_name?: string
}

/** The administrators' identity provider (RFC-022 revision 4). */
export interface PlatformIdP {
  configured: boolean
  enabled: boolean
  display_name?: string
  issuer?: string
  client_id?: string
  /** The secret itself is write-only and never returned. */
  has_client_secret: boolean
  redirect_uri?: string
  scopes?: string[]
  require_idp: boolean
  trusted_acr_values: string[]
  trusted_amr_values: string[]
  authorization_endpoint?: string
  token_endpoint?: string
  jwks_uri?: string
  token_endpoint_auth_method?: string
  updated_at?: string
}

export interface PlatformIdPInput {
  enabled: boolean
  display_name: string
  issuer: string
  client_id: string
  /** Empty keeps the stored secret. */
  client_secret?: string
  redirect_uri: string
  scopes?: string[]
  require_idp: boolean
  trusted_acr_values?: string[]
  trusted_amr_values?: string[]
}

export interface AdminLoginResult {
  status: AdminLoginStatus
  /** Only for mfa_enrollment_required. */
  otpauth_uri?: string
  secret?: string
  /** The second factors this administrator may use, preferred first. */
  methods?: AdminSignInMethod[]
  /** A promoted administrator's first setup also needs their account's code. */
  account_code_required?: boolean
}

export interface AdminOrganization {
  id: string
  name: string
  slug: string
  description?: string
  created_at: string
  active_members: number
  /**
   * The latest sign-in of any active member (per account, so a sign-in for
   * another organization counts); absent when nobody signed in yet.
   */
  last_member_sign_in_at?: string
  /**
   * Owners' addresses: only on the organization's own page, for ops_admin and
   * above (that view is audited). Empty in the list and for read-only.
   */
  owner_emails: string[]
  /** Distinct domains of the owners' addresses (list column); empty for read-only. */
  owner_domains: string[]
  owner_count: number
  saml_enabled: boolean
  active_identity_providers: number
  verified_domains: number
  sso_enforced: boolean
  /** At least one limit or module deny is set for the organization. */
  limits_apply: boolean
  /** Platform status: a suspended organization is refused to every credential. */
  status: 'active' | 'suspended' | 'pending_deletion'
  suspended_at?: string
  /** ops_admin and above; read-only administrators and members never get it. */
  suspended_reason?: string
  /** An owner scheduled the deletion for this time. */
  deletion_due_at?: string
  /**
   * The ownership invitation of an organization created for an existing
   * account and waiting for that account to accept (absent once accepted).
   */
  owner_invitation?: AdminOwnerInvitation
  /**
   * The installation can send email (the organization's own page and the
   * create answer only; absent in the list). False: an invited account is
   * not told, and a new owner's set-password link is handed over by the
   * administrator.
   */
  email_delivery?: boolean
}

/** pending | expired | declined | canceled */
export type AdminOwnerInvitationStatus = 'pending' | 'expired' | 'declined' | 'canceled'

export interface AdminOwnerInvitation {
  status: AdminOwnerInvitationStatus
  /** ops_admin and above only. */
  invitee_email?: string
  /** Times the invitee was emailed; 0 when it was never sent (no email). */
  send_count: number
  resends_left: number
  /** Earliest next send (absent when no send is left or it was never sent). */
  resend_available_at?: string
  expires_at: string
  /** Absent when the invitee was never emailed. */
  last_sent_at?: string
  /** Web app page where the invitee accepts after signing in (open invitations, not a secret). */
  accept_url?: string
  created_at: string
  responded_at?: string
}

export interface AdminOrganizationList {
  data: AdminOrganization[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface CreateOrganizationInput {
  name: string
  slug: string
  description?: string
  /** May be someone without an account yet: the API creates it. */
  owner_email: string
  /** Name for a newly created owner account. */
  owner_name?: string
}

/**
 * POST /admin/tenants response. `owner_setup` is present when the owner's
 * account was created by this call; its `setup_token` (no email sent) is shown
 * once and never stored.
 */
export interface CreatedOrganization extends AdminOrganization {
  owner_setup?: SetupLinkOutcome
  /** The owner email already had an account: it was invited to own the organization. */
  owner_invited?: boolean
}

/** Answer of a request that invited an existing account to own an organization. */
export interface AdminOwnerInvitationResult {
  owner_invitation: AdminOwnerInvitation
}

/** Membership level an admin can give someone they add to an organization. */

export interface AdminOrganizationUser {
  user_id: string
  email: string
  name: string
  /** owner | admin | member | viewer */
  role: string
  status: string
  pending_setup: boolean
  joined_at: string
}

export interface AdminOrganizationUserList {
  /** Empty when redacted: a read-only administrator sees counts only. */
  data: AdminOrganizationUser[]
  by_role: Record<string, number>
  /**
   * Owners who can act: active membership, account active and not erased.
   * Zero while owners exist means the organization needs an owner recovery.
   * Every role gets it, also the read-only one that gets no rows.
   */
  active_owner_count?: number
  redacted?: boolean
  total: number
}

/**
 * POST /admin/tenants/{id}/users: the platform console only creates the FIRST
 * owner of an organization that has none (409 otherwise). No role choice.
 */
export interface AdminCreateOrganizationUserInput {
  email: string
  name: string
}

/** Owner recovery: a new owner when every owner is suspended (super admin). */
export interface AdminOwnerRecoveryInput {
  email: string
  name: string
  reason: string
  totp_code?: string
}

/** Same shape as the tenant-side create-user response. */
export interface AdminCreatedOrganizationUser extends SetupLinkOutcome {
  user: { id: string; email: string; name: string }
  membership_id: string
  role: string
}

/**
 * The base tier that held each platform permission before platform roles. Only
 * used for an identity that carries no permission list; the API always sends
 * one, so this keeps hand-built identities (tests, stories) meaningful.
 */
const PERMISSION_MIN_TIER: Record<string, AdminRole> = {
  'platform.console.read': 'readonly',
  'platform.tenants.read': 'readonly',
  'platform.roles.read': 'readonly',
  'platform.settings.read': 'readonly',
  'platform.sensors.read': 'readonly',
  'platform.audit.read': 'readonly',
  'platform.tenants.members.read': 'ops_admin',
  'platform.tenants.create': 'ops_admin',
  'platform.tenants.lifecycle': 'ops_admin',
  'platform.tenants.owner_bootstrap': 'ops_admin',
  'platform.tenants.limits.write': 'ops_admin',
  'platform.users.read': 'ops_admin',
  'platform.users.support': 'ops_admin',
  'platform.announcements.write': 'ops_admin',
  'platform.sensors.jobs.read': 'ops_admin',
  'platform.feeds.manage': 'ops_admin',
  'platform.ai_clients.manage': 'ops_admin',
  'platform.support.access': 'ops_admin',
}

/**
 * Whether the session acts with platform permission p now (RFC-134). Hiding is
 * a convenience: the API decides on its own.
 */
export function adminHas(admin: AdminIdentity | null | undefined, p: string): boolean {
  if (!admin) return false
  if (admin.permissions) return admin.permissions.includes(p)
  return adminCan(admin.role, PERMISSION_MIN_TIER[p] ?? 'super_admin')
}

/** Whether an elevation could give the session platform permission p. */
export function adminMayHave(admin: AdminIdentity | null | undefined, p: string): boolean {
  if (!admin) return false
  if (admin.max_permissions) return admin.max_permissions.includes(p)
  return adminCan(admin.max_role ?? admin.role, PERMISSION_MIN_TIER[p] ?? 'super_admin')
}

/** Whether an elevation would give the session more than it acts with now. */
export function adminCanElevate(admin: AdminIdentity | null | undefined): boolean {
  if (!admin || admin.elevated_until) return false
  if (admin.max_permissions && admin.permissions) {
    const now = admin.permissions
    return admin.max_permissions.some((p) => !now.includes(p))
  }
  return admin.role === 'readonly' && (admin.max_role ?? admin.role) !== 'readonly'
}

/** A read-only session that could unlock platform permission p. */
export function adminMayUnlock(admin: AdminIdentity | null | undefined, p: string): boolean {
  return !adminHas(admin, p) && adminCanElevate(admin) && adminMayHave(admin, p)
}

/** The built-in platform roles, in display order (RFC-134). */
export const PLATFORM_ROLE_KEYS = [
  'platform_owner',
  'platform_admin',
  'platform_viewer',
  'operator',
  'support',
  'security_auditor',
  'billing',
] as const

/**
 * The roles a session may elevate as: each held role but the read-only one,
 * and the admin role for an owner. An identity without roles (an older API)
 * gets the tier names.
 */
export function elevationChoices(admin: AdminIdentity): string[] {
  if (!admin.roles) {
    const max = admin.max_role ?? admin.role
    return (['super_admin', 'ops_admin'] as AdminRole[]).filter((r) => adminCan(max, r))
  }
  const held = new Set(admin.roles)
  if (held.has('platform_owner')) held.add('platform_admin')
  return PLATFORM_ROLE_KEYS.filter((k) => k !== 'platform_viewer' && held.has(k))
}

/**
 * What the session acts as now, as a dictionary key and English name, in the
 * platform role names the elevation dialog offers (RFC-134): the role it is
 * elevated as, "read-only" while an elevation would add something, else the
 * first role it holds. The legacy tier names are only a fallback for an
 * identity that carries no roles.
 */
export function actingRoleLabel(admin: AdminIdentity): { key: string; fallback: string } {
  if (admin.elevated_as) {
    return roleNameParts(admin.elevated_as)
  }
  if (adminCanElevate(admin)) {
    return { key: 'admin.shell.actingReadOnly', fallback: 'Read-only until you elevate' }
  }
  const held = PLATFORM_ROLE_KEYS.find((k) => admin.roles?.includes(k))
  if (held) return roleNameParts(held)
  return roleNameParts(admin.role)
}

/** super_admin > ops_admin > readonly. */
export function adminCan(role: AdminRole | undefined, needed: AdminRole): boolean {
  const rank: Record<AdminRole, number> = { readonly: 0, ops_admin: 1, super_admin: 2 }
  return role !== undefined && rank[role] >= rank[needed]
}

export interface AdminUserRecord {
  id: string
  email: string
  name: string
  role: AdminRole
  is_active: boolean
  last_used_at?: string
  last_used_ip?: string
  created_at: string
  updated_at: string
  is_break_glass: boolean
  break_glass_tested_at?: string
  break_glass_test_overdue: boolean
  password_change_required: boolean
  idp_bound: boolean
  idp_bound_at?: string
}

export interface Paged<T> {
  data: T[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

/** The Users list's state tabs (the API's `state` values). */
export const PLATFORM_USER_STATES = [
  'all',
  'active',
  'unverified',
  'locked',
  'blocked',
  'mfa_off',
  'platform_admins',
] as const
export type PlatformUserState = (typeof PLATFORM_USER_STATES)[number]

/** One account in the Users list: no name, no organization data. */
export interface PlatformUserListItem {
  id: string
  email: string
  status: string
  auth_provider: string
  email_verified: boolean
  locked: boolean
  blocked: boolean
  last_login_at?: string
  created_at: string
  memberships: number
  mfa_enabled: boolean
  is_platform_admin: boolean
  erased: boolean
}

/** A page of the Users list with the count of each state under the search. */
export interface PlatformUserList extends Paged<PlatformUserListItem> {
  counts: Partial<Record<PlatformUserState, number>>
  /** Set when the search is one whole email address. */
  sign_in?: SignInAnswerData
}

/** Why one address cannot sign in (server/docs/specs/refused-sign-ins-stay-visible.md). */
export interface SignInAnswerData {
  cause: string
  /** There may be an account this administrator may not see. */
  may_be_hidden: boolean
  account_id?: string
  auth_provider?: string
  locked_until?: string
  last_failure_at?: string
  email_delivery: boolean
  /** Tries that left nothing on an account, latest first. */
  refused: { reason: string; tries: number; first_at?: string; last_at?: string }[]
  records_available: boolean
  records_complete: boolean
  kept_days: number
}

export interface AdminAuditEntry {
  id: string
  admin_id?: string
  admin_email: string
  action: string
  resource_type?: string
  resource_id?: string
  resource_name?: string
  request_method?: string
  request_path?: string
  response_status?: number
  ip_address?: string
  success: boolean
  error_message?: string
  created_at: string
}

/** Scanner target type -> asset type (GET /admin/target-mappings). */
export interface TargetMapping {
  id: string
  target_type: string
  asset_type: string
  /** Lower sorts first; 10 is the primary mapping. */
  priority: number
  is_active: boolean
  is_primary: boolean
  description?: string
  created_by?: string
  created_at: string
  updated_at: string
}

/** One pair of the asset type catalog: read-only, changes with a release. */
export interface RegistryTargetPair {
  target_type: string
  asset_type: string
  sub_type?: string
}

export interface TargetMappingStats {
  total: number
  by_target_type: Record<string, number>
  by_asset_type: Record<string, number>
  active_count: number
  inactive_count: number
}

export interface CreateTargetMappingInput {
  target_type: string
  asset_type: string
  priority?: number
  is_active?: boolean
  description?: string
  /** Why the mapping is added (10 to 500 characters); kept in the audit row. */
  reason: string
}

/** The pair (target type, asset type) cannot change after creation. */
export interface UpdateTargetMappingInput {
  priority?: number
  is_active?: boolean
  description?: string
  /** Why the mapping changes (10 to 500 characters); kept in the audit row. */
  reason: string
}

/** GET /admin/target-mappings/types: the values the API accepts. */
export interface TargetMappingTypes {
  target_types: string[]
  asset_types: string[]
}

/** GET /admin/overview: the console's attention counts (any admin role). */
export interface AdminOverview {
  organizations: {
    total: number
    without_owner: number
    without_owner_sample: { id: string; name: string }[]
  }
  security: {
    break_glass_sign_ins_7d: number
    failed_admin_actions_24h: number
    /** Sign-up burst alerts raised in the last 24 hours. */
    signup_bursts_24h?: number
    break_glass_tests_overdue: number
  }
  /** What waits in the Requests inbox. */
  requests?: {
    access_pending: number
    access_oldest_pending_seconds: number
    /** Other owners' requests this administrator may approve (0 for anyone else). */
    approvals_waiting?: number
    approvals_oldest_pending_seconds?: number
  }
  platform: {
    schema_version: number
    /** Newest migration the running API ships; 0 when unknown. */
    schema_shipped: number
    schema_dirty: boolean
    schema_known: boolean
    platform_sensors: { total: number; online: number; offline: number }
    commands_pending: number
    command_oldest_pending_seconds: number
    scan_runs_past_deadline: number
    outbox_failed: number
    outbox_dead: number
    /** Live automations whose AI step is refused because of their owner; null: not known. */
    ai_automations_owner_refused?: number | null
  }
  generated_at: string
}

/** One account in Console > Users (account-level facts only). */
export interface PlatformUser {
  id: string
  email: string
  name: string
  status: string
  /** local | oidc | google | github | microsoft | saml */
  auth_provider: string
  email_verified: boolean
  locked: boolean
  locked_until?: string
  /** The failures that still count towards a lock. */
  failed_logins: number
  /** Places (a browser, a network, the code step) paused on their own. */
  paused_places?: number
  paused_until?: string
  /** The last counted failure; a try during a lock is not counted. */
  last_failed_login_at?: string
  /** wrong_password | wrong_code; absent when neither fits. */
  last_failed_login_reason?: string
  last_login_at?: string
  created_at: string
  memberships: number
  mfa_enabled: boolean
  is_platform_admin: boolean
  erased: boolean
  /** Blocked platform-wide: no sign-in, API key or MCP token anywhere. */
  blocked: boolean
  blocked_at?: string
  blocked_reason?: string
}

export interface PlatformUserDetail extends PlatformUser {
  /** The server can send email. False: copy a reset link, mark email verified. */
  email_delivery?: boolean
  sign_in?: SignInAnswerData
  membership_list: {
    tenant_id: string
    tenant_name: string
    tenant_slug: string
    role: string
    status: string
    joined_at: string
  }[]
  identities: {
    issuer: string
    subject: string
    tenant_id?: string
    created_at: string
    last_used_at?: string
  }[]
  sessions: {
    id: string
    ip_address?: string
    user_agent?: string
    auth_method: string
    created_at: string
    last_activity_at: string
    expires_at: string
  }[]
}

export type PlatformUserAction =
  | 'revoke-sessions'
  | 'unlock'
  | 'password-reset'
  | 'verification-emails'
  | 'block'
  | 'unblock'
  | 'mark-verified'
  | 'mfa/reset'

/** POST /admin/platform-users/{id}/reset-link: shown once, never stored. */
export interface PlatformUserResetLink {
  link: string
  expires_at: string
}

/** GET /admin/sessions: one open console session (super admin). */
export interface AdminConsoleSession {
  id: string
  admin_id: string
  admin_email: string
  admin_name: string
  admin_role: AdminRole
  break_glass: boolean
  /** password | idp */
  auth_method: string
  mfa_verified: boolean
  ip_address?: string
  user_agent?: string
  created_at: string
  last_seen_at: string
  expires_at: string
  /** The session making the request. */
  current: boolean
}

/** The protected actions of four-eyes approvals. */
export type AdminApprovalAction =
  | 'admin.grant_super_admin'
  | 'admin.revoke_super_admin'
  | 'console_mfa.disable'
  | 'platform_idp.remove'
  | 'platform_idp.change'
  | 'admin.reset_credentials'
  | 'signup.open'
  | 'audit_chain.rebaseline'
  | 'organization.purge'
  | 'organization.recover_owner'
  | 'user.reset_mfa'
  | 'admin.promote_super_admin'
  | 'private_networks.open'
  | 'platform_role.assign'
  | 'second_approval.off'
  | 'tenable_connector.designate'

export type AdminApprovalStatus =
  'pending' | 'approved' | 'rejected' | 'canceled' | 'expired' | 'used'

/** GET /admin/approvals: one request for a second super admin's approval. */
export interface AdminApproval {
  id: string
  action: AdminApprovalAction | string
  target: string
  target_label?: string
  reason: string
  status: AdminApprovalStatus
  requested_by_id: string
  requested_by_email?: string
  requested_at: string
  expires_at: string
  decided_by_email?: string
  decided_at?: string
  decision_note?: string
  used_at?: string
  /** The caller asked: may cancel, never decide. */
  mine: boolean
}

export interface AdminApprovalList {
  four_eyes: {
    /** Another super admin can approve the caller's requests. */
    active: boolean
    /** Active, named (not break-glass) super admins. */
    approvers: number
    /** The caller may approve others' requests (not break-glass). */
    can_approve: boolean
  }
  ttl_hours: number
  data: AdminApproval[]
}

interface AdminOpsComponent {
  ok: boolean
  latency_ms: number
  configured: boolean
  error?: string
}

/** GET /admin/operations: the installation's health (any admin role). */
export interface AdminOperations {
  build: { version: string; commit?: string; build_time?: string; channel?: string }
  schema: { applied: number; shipped: number; dirty: boolean; known: boolean }
  database: AdminOpsComponent & {
    open_connections: number
    in_use: number
    idle: number
    max_open: number
    wait_count: number
  }
  redis: AdminOpsComponent
  queues: {
    commands_pending: number
    commands_running: number
    command_oldest_pending_seconds: number
    scan_runs_open: number
    scan_runs_past_deadline: number
    outbox_pending: number
    outbox_failed: number
    outbox_dead: number
    outbox_oldest_pending_seconds: number
  }
  sensors: {
    platform: boolean
    health: string
    config_health?: string
    sdk_version?: string
    count: number
  }[]
  /** SDK releases with a published security advisory. */
  sdk_advisories?: string[]
  /** How sensors reach this installation; absent when not wired. */
  sensor_transport?: AdminSensorTransport
  controllers: {
    name: string
    running: boolean
    last_reconcile_at?: string
    errors_total: number
  }[]
  checked_at: string
}

/** The sensor protocol v3 bindings and the gRPC self-probe (api RFC-059). */
export interface AdminSensorTransport {
  /** auto: protocol v3 served; off: every sensor on protocol v2. */
  mode: 'auto' | 'off'
  https_path?: string
  grpc: {
    /** advertised: offered to sensors; pending: first probe; unavailable: see reason. */
    state: 'advertised' | 'pending' | 'unavailable'
    endpoint?: string
    requires_alpn?: boolean
    reason?: string
    checked_at?: string
  }
}

/** A platform announcement in the console (GET /admin/announcements). */
export interface AdminAnnouncement {
  id: string
  message: string
  severity: 'info' | 'warning' | 'maintenance'
  starts_at: string
  ends_at?: string
  state: 'scheduled' | 'active' | 'ended'
  created_at: string
}

/** One threat-intelligence feed's sync state (GET /admin/threat-intel/sync). */
export type ThreatIntelFeedState =
  'up_to_date' | 'waiting_for_publisher' | 'stale' | 'failing' | 'refused' | 'running' | 'off'

/** One upstream source named by the applied vulnerability bundle. */
export interface ThreatIntelBundleSource {
  name: string
  as_of?: string
  fresh: boolean
}

/** The vulnerability bundle feed's own progress. */
export interface ThreatIntelBundleDetail {
  applied_sequence: number
  keyset_version: number
  root_key_id?: string
  kind?: string
  bundle_created_at?: string
  sources: ThreatIntelBundleSource[]
}

/** A platform-wide intelligence feed as the server computes its status. */
export interface ThreatIntelFeed {
  source: string
  enabled: boolean
  state: ThreatIntelFeedState
  /** Classifies the last failure; `error_params` fills its message. */
  error_code?: string
  error_params?: Record<string, string>
  /** The raw text of the last failure (platform admin route only). */
  last_error?: string
  last_attempt_at?: string
  last_success_at?: string
  failing_since?: string
  next_run_at?: string
  /** Size of the stored catalog, and what the last run wrote. */
  catalog_records: number
  records_changed: number
  data_as_of?: string
  interval_seconds: number
  stale_after_seconds: number
  detail?: ThreatIntelBundleDetail
}

/** A release in the signed release feed. */
export interface ReleaseFeedRelease {
  version: string
  published_at: string
  notes_url?: string
}

/** A security advisory in the signed release feed. */
export interface ReleaseFeedAdvisory {
  id: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  title: string
  introduced?: string
  fixed_in: string
  published_at: string
  url?: string
}

/** Error codes of the last online check or of a refused import. */
export type VersionCheckErrorCode =
  | 'unreachable'
  | 'not_published'
  | 'http_status'
  | 'too_large'
  | 'invalid'
  | 'rollback'
  | 'conflict'
  | 'expired'
  | 'no_key'

/** GET /admin/version-check/: what the release feed says about this instance. */
/** The newest release of one first-party component (a sensor product, the SDK). */
export interface ReleaseFeedComponent {
  /** The versions.yaml section: "sensor", "connector-tenable", "sdk". */
  component: string
  version: string
  published_at: string
  notes_url?: string
  /** Image manifest digest the install snippets pin ("sha256:..."). */
  digest?: string
}

export interface VersionCheckStatus {
  enabled: boolean
  /** VERSION_CHECK_ENABLED=false keeps the online check off; the console cannot turn it on. */
  locked_by_environment?: boolean
  configured: boolean
  feed_url: string
  source?: 'online' | 'import'
  applied_at?: string
  feed_issued_at?: string
  feed_expires_at?: string
  last_attempt_at?: string
  last_error?: VersionCheckErrorCode
  next_check_at?: string
  running: string
  comparable: boolean
  latest?: string
  update_available: boolean
  newer: ReleaseFeedRelease[]
  /** Newest release of each first-party sensor product and the SDK, from the applied feed. */
  components?: ReleaseFeedComponent[]
  advisories: ReleaseFeedAdvisory[]
  severity?: ReleaseFeedAdvisory['severity']
  fixed_in?: string
  stale: boolean
}

/** Status of one key, certificate or signature root (GET /admin/keys). */
export type KeyStatus = 'healthy' | 'expires_soon' | 'expired' | 'unknown'
/** Where a key comes from. */
export type KeySource = 'generated' | 'environment' | 'console' | 'derived'

/** One entry of the installation's key inventory: public facts only, never key material. */
export interface KeyInventoryEntry {
  /** Stable id; the page translates by it. */
  id: string
  group: 'installation' | 'sensors' | 'sign_in'
  /** Plain-words English purpose (the page's fallback text). */
  purpose: string
  kind: 'secret' | 'signing_key' | 'signature_root' | 'certificate_authority' | 'certificate'
  algorithm?: string
  key_ids?: string[]
  fingerprint?: string
  source: KeySource
  /** The server setting that sets or overrides it. */
  setting?: string
  configured: boolean
  created_at?: string
  expires_at?: string
  status: KeyStatus
  never_rotate: boolean
  count?: number
  followed_by?: { sensors: number; sensors_online: number }
}

/** GET /admin/keys: the Keys and trust page (read-only). */
export interface KeyInventory {
  generated_at: string
  items: KeyInventoryEntry[]
}

/** GET /admin/system: service health, storage, backup, certificates and version (any admin role, read-only; RFC-114). */
export interface AdminSystem {
  services: {
    name: 'api' | 'postgres' | 'redis' | 'web' | 'gateway' | 'sensors' | 'content_packs'
    configured: boolean
    ok: boolean
    latency_ms: number
    code?: 'unreachable' | 'unhealthy' | 'unreadable' | 'missing_files'
    /** Online sensors, or content packs without their stored files, by row. */
    detail?: number
  }[]
  storage: {
    volumes: {
      name: string
      ok: boolean
      total_bytes: number
      used_bytes: number
      free_bytes: number
      free_ratio: number
      /** 0 ok, 1 warning, 2 critical. */
      level: number
    }[]
    database_bytes: number
    database_ok: boolean
  }
  backup: {
    reported: boolean
    last_success_at?: string
    age_seconds?: number
    last_failed?: boolean
    level: number
  }
  certificates: {
    name: string
    ok: boolean
    not_after?: string
    expires_in_seconds?: number
    level: number
  }[]
  version: {
    running: string
    channel?: string
    check?: {
      enabled: boolean
      configured: boolean
      last_attempt_at?: string
      last_error?: string
      /** Last time a verified release feed was applied (last success). */
      applied_at?: string
      latest?: string
      update_available: boolean
      advisories: number
      severity?: string
      stale: boolean
    }
  }
  level: number
  checked_at: string
  /** the saved outbound setting, when the server reports it */
  outbound?: { state: OutboundState; version: number; held_classes?: string[] }
}

/** One row of GET /admin/configuration (RFC-022 revision 22). Secrets come back as is_set only. */
export interface ConfigurationItem {
  key: string
  group:
    | 'instance'
    | 'sign_in'
    | 'email'
    | 'scanning'
    | 'storage'
    | 'ai'
    | 'console'
    | 'audit'
    | 'updates'
    | 'alerts'
  managed: 'console' | 'server'
  source: 'console' | 'environment' | 'default'
  value?: string
  secret?: boolean
  is_set?: boolean
  env_var?: string
  ceiling?: boolean
  /** The environment variable that pins this console setting, when set. */
  locked_by?: string
  restart_required: boolean
  page?: string
  planned?: boolean
  changed_at?: string
  changed_by?: string
}

/** Who changed a console setting and when (absent: never in the console). */
export interface SettingChange {
  changed_at?: string
  changed_by?: string
}

/**
 * Security > Approvals: whether opening private network ranges and giving a
 * platform role also need another platform owner (GET/PUT /admin/settings/second-approval).
 */
export interface SecondApprovalSettings extends SettingChange {
  enabled: boolean
  /** console or default (off) */
  source: string
  /** another platform owner can approve, so it can be turned on */
  can_enable: boolean
  version: number
}

/** The platform layer of the scan identification markers. */
export interface ScanIdentificationSettings extends SettingChange {
  user_agent: string
  /** A rotation list instead of user_agent. */
  user_agents: string[]
  /** Locks the User-Agent or the list. */
  user_agent_enforced: boolean
  headers: { name: string; value: string; enforced: boolean }[]
  query?: { name: string; value: string } | null
  query_enforced: boolean
  identification_required: boolean
  max_headers: number
  max_user_agents: number
  stored: boolean
  version: number
}

/** The lowest two-factor requirement of every organization; organizations may only raise it. */
export type MFAFloor = 'none' | 'admins' | 'everyone'

/** Settings > Two-factor: the platform floor (GET/PUT /admin/settings/auth-mfa). */
export interface MFAFloorSettings extends SettingChange {
  floor: MFAFloor
  /** console, migration or default */
  source: string
  default: MFAFloor
  env_var: string
  grace_days_existing: number
  grace_days_new: number
  effective_from?: string
  /** An upgraded install still on the seeded "none": raising it is recommended. */
  recommend_raise: boolean
  version: number
}

/** Whether an organization's own mail relay carries its organization mail. */
export type EmailRelayMode = 'off' | 'verified_sender' | 'on'

/** Settings > E-mail: the organization relay mode (GET/PUT /admin/settings/email-relay). */
export interface EmailRelaySettings extends SettingChange {
  mode: EmailRelayMode
  /** console or default */
  source: string
  default: EmailRelayMode
  env_var: string
  version: number
}

/**
 * System > Leaked credentials: whether imported leaked secret values are kept
 * for organizations that never chose (GET/PUT /admin/settings/leaked-secret-storage).
 */
export interface LeakedSecretStorageSettings extends SettingChange {
  store_by_default: boolean
  /** console or default */
  source: string
  /** the value while nothing is stored: on self-managed, off on a managed service */
  default: boolean
  version: number
}

/** Old leaked accounts with extra fields in clear text, over all organizations. */
export interface LeakedClearFields {
  accounts: number
  organizations: number
  /** false while the server has no encryption key */
  can_encrypt: boolean
}

/** What one run of the encryption did; `left` > 0: run it again. */
export interface LeakedClearFieldsResult {
  encrypted: number
  skipped: number
  left: number
}

/** One opened private range. */
export interface PrivateRange {
  cidr: string
  note?: string
  /** wider than /24 (IPv4) or /64 (IPv6) */
  wide: boolean
}

/** System > Private networks: the private ranges outbound requests may reach. */
/**
 * System > Threat intelligence > Feed address: where the signed
 * vulnerability feed is fetched from (GET/PUT /admin/settings/vulnfeed-sources).
 * The signing root and the local bundle folder are read only here.
 */
export interface VulnFeedSourcesSettings extends SettingChange {
  base_url: string
  /** tried after the release address in direct mode only */
  mirrors: string[]
  default_base_url: string
  default_mirrors: string[]
  /** default, environment or console */
  source: string
  locked_by_environment: boolean
  env_vars: string[]
  max_mirrors: number
  /** the pinned root is the official feed's (otherwise set on the server) */
  root_official: boolean
  /** the pinned root's public key fingerprint */
  root_key_id: string
  /** the server reads the feed from a local folder (the path is never sent) */
  bundle_dir_set: boolean
  version: number
}

/** One address of a feed test fetch (POST /admin/settings/vulnfeed-sources/test). */
export interface FeedProbeResult {
  origin: string
  ok: boolean
  format?: string
  sequence?: number
  created_at?: string
  keyset_version?: number
  /** the newest release there is older than the one applied */
  behind?: boolean
  /** blocked_address, not_verified or not_configured (the cause is only in the server log) */
  error?: string
}

export interface PrivateDestinationsSettings extends SettingChange {
  /** set on the server (OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS), read only here */
  server_ranges: PrivateRange[]
  ranges: PrivateRange[]
  /** the console ranges the answering server applies now */
  in_force: string[]
  refresh_seconds: number
  /** the development-only switch opens every private range */
  all_private_open: boolean
  /** SIGNUP_MODE=open: anyone may create an organization, so no range can be opened */
  signup_open: boolean
  max_ranges: number
  version: number
}

export type DestinationVerdict = 'allowed' | 'allowed_private' | 'blocked_private' | 'hard_blocked'

export interface DestinationAddress {
  address: string
  verdict: DestinationVerdict
  opened_by?: string
  source?: 'server' | 'console'
  all_private_open?: boolean
  suggested?: string
  hard_block?: string
}

export interface DestinationTestResult {
  host: string
  name_blocked: boolean
  addresses: DestinationAddress[]
}

/** Settings > CAPTCHA: the Turnstile keys; the secret is never returned. */
export interface CaptchaSettings extends SettingChange {
  site_key: string
  secret_set: boolean
  source: 'none' | 'console' | 'environment'
  locked_by_environment: boolean
  env_var: string
  version: number
}

/** One social login provider; the client secret is never returned. */
export interface SocialProvider {
  provider: 'google' | 'github' | 'microsoft'
  enabled: boolean
  client_id: string
  secret_set: boolean
  /** The exact callback address to register at the provider. */
  redirect_uri: string
  /** Custom scopes; empty means the provider's defaults. */
  scopes: string[]
  default_scopes: string[]
  source: 'none' | 'console' | 'environment'
  locked_by_environment: boolean
  env_var: string
  /** Sign-in with the provider is offered right now. */
  active: boolean
  /** The stored secret does not decrypt: the provider is off until replaced. */
  undecryptable: boolean
}

/** Settings > Social login. */
export interface SocialLoginSettings extends SettingChange {
  providers: SocialProvider[]
  /** OAUTH_ENABLED on the server; false switches every provider off. */
  master_enabled: boolean
  javascript_origin: string
  /** Who may create an account by public sign-up. */
  signup_accounts: 'closed' | 'domain' | 'open'
  version: number
}

export type SocialCheckResult =
  'valid' | 'invalid' | 'redirect_mismatch' | 'unreachable' | 'unknown'

/** The deployment region, set once before the first organization. */
export interface RegionSettings extends SettingChange {
  region: string
  source: 'none' | 'console' | 'environment'
  locked_by_environment: boolean
  env_var: string
  settable: boolean
}

/** The default storage quota of organizations (0: no quota). */
export interface StorageQuotaSettings extends SettingChange {
  default_mb: number
  source: 'console' | 'environment'
  env_var: string
  environment_mb: number
  max_mb: number
  version: number
}

/** System > Threat intelligence: how old the vulnerability data may be. */
export interface FeedFreshnessLimits extends SettingChange {
  /** The limit of the vulnerability bundle and of CISA KEV, which rides it. */
  bundle_hours: number
  /** EPSS follows: a day more, at least 36 hours. */
  epss_hours: number
  source: 'default' | 'console'
  default_hours: number
  min_hours: number
  max_hours: number
  version: number
}

/** The outcome of one alert message; `code` is a fixed word, never the receiver's text. */
export interface AlertResult {
  at: string
  code: string
  status?: number
}

/** One place that receives the alerts for administrators. */
export interface AlertDestination {
  id: 'email' | 'webhook'
  state: 'off' | 'not_confirmed' | 'working' | 'broken'
  set: boolean
  host?: string
  recipients?: number
  last_message?: AlertResult
  last_test?: AlertResult
  broken_since?: string
  /** The last test was accepted and nobody answered yet whether it was seen. */
  ask_seen: boolean
}

export interface AlertDestinations {
  /** False: no destination works, alerts reach nobody. */
  reached: boolean
  destinations: AlertDestination[]
}

/** Settings > Alerts: the alert webhook; address and secret never returned. */
export interface AlertWebhookSettings extends SettingChange {
  enabled: boolean
  url_set: boolean
  url_host?: string
  secret_set: boolean
  version: number
}

/** Settings > AI provider: the platform AI provider; the key is never returned. */
export interface PlatformAISettings extends SettingChange {
  enabled: boolean
  provider: string
  model: string
  base_url: string
  allow_private: boolean
  allowed_models: string[]
  /** Requests the provider gets at the same time; 0: not chosen. */
  max_parallel: number
  /** The number that applies. */
  parallel: number
  /** Where the key goes at an own address (absent on an older server). */
  sign_in?: string
  /** Names of the extra headers; the values are never sent back. */
  header_names?: string[]
  /** Requests a minute from each API server, and one organization's share; 0: not chosen. */
  calls_per_minute?: number
  tenant_calls_per_minute?: number
  /** How long an answer may take; 0: the default. */
  answer_seconds?: number
  /** Certificate authorities trusted for this connection only. */
  ca_pem?: string
  authorities?: AIAuthority[]
  allow_org_provider: boolean
  org_policy_version: number
  key_set: boolean
  locked_by_environment: boolean
  providers: string[]
  /** This provider can be marked as internal (absent on an older server). */
  may_be_internal?: boolean
  /** The mark in force; who set it and when. */
  internal?: SettingChange & { run_by: string }
  /** How many organizations could then choose to send it real data. */
  organizations?: number
  version: number
}

/** A built-in platform role (RFC-134). */
export interface PlatformRoleInfo {
  key: string
  name: string
  description: string
  /** Base roles follow the administrator's tier; one per administrator. */
  base: boolean
  tier: AdminRole
  permissions: string[]
  /** Named administrators holding it (active, not emergency access). */
  holders: number
  /** Emergency access (break-glass) accounts holding it, counted apart. */
  emergency_holders?: number
}

/** The platform permission catalog and built-in roles. */
export interface PlatformRolesCatalog {
  roles: PlatformRoleInfo[]
  permissions: { key: string; baseline: boolean; description: string }[]
  named_owners: number
  owners_warning: boolean
}

/** One administrator's platform roles. */
export interface PlatformRoleAssignment {
  admin_id: string
  email: string
  name: string
  active: boolean
  break_glass: boolean
  roles: string[]
}

/** One proxy of the outbound connections setting (password never returned). */
export interface OutboundProxy {
  id: string
  url: string
  username?: string
  password_set: boolean
  /** refused an address and accepted the name, on the answering server */
  decides_by_name?: boolean
}

/** Why an outbound request failed, for administrators. */
export type OutboundProblem =
  | 'ok'
  | 'dns'
  | 'lookup_not_allowed'
  | 'blocked'
  | 'proxy_unreachable'
  | 'proxy_auth'
  | 'proxy_auth_windows'
  | 'proxy_refused'
  | 'tls_untrusted'
  | 'timeout'
  | 'unreachable'
  | 'failed'
  | 'held'

/** Whether the saved outbound setting can be used; anything but ok holds traffic. */
export type OutboundState = 'ok' | 'passwords_unreadable' | 'invalid' | 'not_read_yet'

/** One destination type: its route and recent outcomes on the answering server. */
export interface OutboundClass {
  class: string
  /** default, direct or a proxy id */
  route: string
  /** the proxy used now (scheme://host:port), empty for direct */
  in_force: string
  known_services: string[]
  probe_url: string
  status: {
    last_success?: string
    last_failure?: string
    last_problem?: OutboundProblem
    ok_24h: number
    failed_24h: number
  }
}

export interface OutboundConnectionsSettings extends SettingChange {
  /** environment (the server environment's proxy applies) or console */
  mode: 'environment' | 'console'
  in_force_source: 'none' | 'environment' | 'console'
  proxies: OutboundProxy[]
  /** proxy id every type follows by default, empty for direct */
  default: string
  no_proxy: string[]
  proxy_lookup: string[]
  ca_bundle: string
  ca_certs: { subject: string; not_after: string; sha256: string }[]
  classes: OutboundClass[]
  /** the server environment's proxies by id */
  environment: Record<string, string>
  /** ignored entries of the server's NO_PROXY; empty in console mode */
  environment_warnings?: { variable: string; entry: string; reason: string }[]
  stored_invalid: boolean
  state?: OutboundState
  /** destination types on hold because the saved setting cannot be used */
  held_classes?: string[]
  refresh_seconds: number
  max_proxies: number
  version: number
}

export interface OutboundProxyInput {
  id: string
  url: string
  username?: string
  /** a new password; empty keeps the saved one */
  password?: string
  clear_password?: boolean
}

export interface OutboundConnectionsInput {
  mode: 'environment' | 'console'
  proxies: OutboundProxyInput[]
  default: string
  routes: Record<string, string>
  no_proxy: string[]
  proxy_lookup: string[]
  ca_bundle: string
}

export interface OutboundTestResult {
  result: OutboundProblem
  status?: number
  route: string
  elapsed_ms: number
}

export type TenableConnectorState =
  | 'not_installed'
  | 'not_chosen'
  | 'previously_used'
  | 'waiting_connector'
  | 'running'
  | 'lost_connection'
  | 'organization_suspended'
  | 'organization_deleted'

export interface TenableConnectorOrganization {
  id: string
  /** Empty, as status is, for a deleted organization. */
  name: string
  status: string
}

/** GET/PUT /admin/settings/tenable-connector. */
export interface TenableConnectorSetting extends SettingChange {
  /** The named organization, null when none is. */
  organization: TenableConnectorOrganization | null
  /** Used the connector before and serves nobody until named. */
  previous: TenableConnectorOrganization | null
  state: TenableConnectorState
  /** Connections on this platform of that organization. */
  affected: number
  version: number
}
