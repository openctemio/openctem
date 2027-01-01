import type { components } from '@/lib/api/generated/api.types'

/**
 * Suppression / Exception types.
 *
 * Mirrors the API contract at `internal/infra/http/handler/suppression_handler.go`
 * (`SuppressionRuleResponse`, `CreateSuppressionRuleRequest`,
 * `UpdateSuppressionRuleRequest`) and the domain enums in
 * `pkg/domain/suppression/entity.go`.
 */

/** Approval lifecycle status of a suppression rule. */
export type SuppressionStatus = 'pending' | 'approved' | 'rejected' | 'expired'

/** Why a finding is being suppressed. */
export type SuppressionType = 'false_positive' | 'accepted_risk' | 'wont_fix'

/** A suppression rule as returned by `GET /api/v1/suppressions`. */
export interface SuppressionRule {
  id: string
  tenant_id: string
  name: string
  description?: string
  suppression_type: SuppressionType
  /** Tool rule ID pattern, e.g. "semgrep.sql-injection". */
  rule_id?: string
  /** Tool name, e.g. "semgrep", "betterleaks". */
  tool_name?: string
  /** File path glob, e.g. "tests/**". */
  path_pattern?: string
  asset_id?: string | null
  status: SuppressionStatus
  /**
   * The approval the rule has: single, peer, security or dual; `single` = its
   * requester decides it alone at creation.
   */
  tier?: string
  requested_by: string
  /** A requester that is not a user, e.g. "ci:gitlab:alice". */
  requested_by_actor?: string
  requested_at: string
  approved_by?: string | null
  approved_at?: string | null
  rejected_by?: string | null
  rejected_at?: string | null
  rejection_reason?: string
  expires_at?: string | null
  created_at: string
  updated_at: string
  /** A stored rule that no criterion narrows; a new one is refused. */
  covers_everything?: boolean
  /**
   * Set when the platform gave the rule an end it did not have (rules made
   * before an end was required); cleared when someone edits the rule.
   */
  review_flagged_at?: string | null
  /** Why the rule is flagged: `no_end_date`. */
  review_reason?: string
  /**
   * In force, but approved by fewer people than the organization's level asks
   * of every rule now (list and read).
   */
  below_level?: boolean
  /**
   * Read of one rule in force: the approval it needs now to close every
   * finding it matches; absent when it has enough.
   */
  needs_tier?: string
  /** Open findings in the caller's data scope that wait for that approval. */
  waiting_findings?: number
  /** More wait than waiting_findings says. */
  waiting_capped?: boolean
  /**
   * Read of one rule that waits for an approval, approvers only: why the
   * caller cannot approve it now (absent when they can). Approve re-checks on
   * the server.
   */
  viewer_approval_refusal?: SuppressionApprovalRefusal
}

/** An approval policy refusal: code (APPROVER_NOT_ELIGIBLE, ...) and reason. */
export interface SuppressionApprovalRefusal {
  code: string
  reason: string
}

/** `POST /api/v1/suppressions/{id}/approve`: the rule plus what the approval closed. */
export interface ApproveSuppressionResponse extends SuppressionRule {
  /** Open findings the approval gave the rule's disposition. */
  applied_findings: number
  /** More matched than one approval closes; the rest stay open. */
  capped: boolean
}

/** `GET /api/v1/suppressions/{id}/preview`: what an approval would close now. */
export interface SuppressionPreview {
  /** Open findings of the organization the rule matches, at most `limit`. */
  matching_open_findings: number
  /** More than `limit` match; an approval closes `limit` of them. */
  capped: boolean
  limit: number
  /** Of those, the findings on assets the caller's data scope covers. */
  in_scope_findings: number
  /** The first few in-scope findings; never findings outside the caller's scope. */
  sample: SuppressionPreviewFinding[]
}

/** One finding of a preview sample. */
export interface SuppressionPreviewFinding {
  id: string
  asset_id: string
  asset_name?: string
  rule_id?: string
  file_path?: string
  title: string
  severity: string
  status: string
}

/** `GET /api/v1/suppressions` list envelope. */
export interface SuppressionListResponse {
  data: SuppressionRule[]
  total: number
}

/**
 * Body for `POST /api/v1/suppressions`: the API contract's own request type,
 * so a form that leaves out a field the API requires (the reason, the note)
 * fails the type check instead of every create failing at run time.
 */
export type CreateSuppressionInput =
  components['schemas']['internal_infra_http_handler.CreateSuppressionRuleRequest']

/** Body for `PUT /api/v1/suppressions/{id}`. */
export interface UpdateSuppressionInput {
  name?: string
  description?: string
  rule_id?: string
  tool_name?: string
  path_pattern?: string
  expires_at?: string | null
}

/** The console's translator (useTranslation().t). */
export type Translate = (
  key: string,
  fallback?: string,
  vars?: Record<string, string | number>
) => string

const plain: Translate = (_key, fallback = '') => fallback

/** English fallbacks of exceptions.type.<type>; render with suppressionTypeLabel. */
export const SUPPRESSION_TYPE_LABELS: Record<SuppressionType, string> = {
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  wont_fix: "Won't fix",
}

/** English fallbacks of exceptions.status.<status>; render with suppressionStatusLabel. */
export const SUPPRESSION_STATUS_LABELS: Record<SuppressionStatus, string> = {
  pending: 'Pending',
  approved: 'Approved',
  rejected: 'Rejected',
  expired: 'Expired',
}

/** Short human summary of a rule's matching criteria for table/scope cells. */
export function suppressionScopeSummary(rule: SuppressionRule, t: Translate = plain): string {
  const parts: string[] = []
  if (rule.tool_name) parts.push(rule.tool_name)
  if (rule.rule_id) parts.push(rule.rule_id)
  if (rule.path_pattern) parts.push(rule.path_pattern)
  if (rule.asset_id) parts.push(t('exceptions.scope.assetScoped', 'asset-scoped'))
  return parts.length ? parts.join(', ') : t('exceptions.scope.any', 'Any finding')
}

export function suppressionTypeLabel(type: SuppressionType, t: Translate = plain): string {
  const fallback = SUPPRESSION_TYPE_LABELS[type]
  return fallback ? t(`exceptions.type.${type}`, fallback) : type
}

export function suppressionStatusLabel(status: SuppressionStatus, t: Translate = plain): string {
  const fallback = SUPPRESSION_STATUS_LABELS[status]
  return fallback ? t(`exceptions.status.${status}`, fallback) : status
}
