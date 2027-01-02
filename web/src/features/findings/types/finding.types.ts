/**
 * Finding Types
 *
 * Type definitions for security findings/vulnerabilities
 */

import type { ApiFindingLastChange } from '../api/finding-api.types'
import type { ApiVia } from '@/features/shared/lib/via'
import type { ApiFindingSteps } from '../api/finding-api.types'
import type { FindingLocation } from '@/features/findings/lib/finding-location'
import type { ApiSlaBasis } from '@/features/findings/api/finding-api.types'

import type { Severity } from '@/features/shared/types'
import { severityStyleParts } from '@/lib/severity-colors'
import type { CriticalityLevel } from '@/lib/criticality'
import type { PriorityClass } from '@/lib/priority-colors'
import type { StatusTone } from '@/lib/status-colors'

// ============================================
// FINDING STATUS (Workflow-based)
// ============================================

/**
 * Finding status - simplified workflow:
 * new → confirmed → in_progress → resolved
 *
 * Terminal states (can reopen to "confirmed"):
 * - false_positive: Not a real issue (requires approval)
 * - accepted: Risk accepted with expiration (requires approval)
 * - duplicate: Linked to another finding
 */
export type FindingStatus =
  | 'new' // Scanner just found it
  | 'confirmed' // Verified as real issue, needs fix
  | 'in_progress' // Being fixed
  | 'fix_applied' // Marked fixed, awaiting verification (scan, retest or security review)
  | 'resolved' // Verified fixed; how is the resolution (scan, retest, security review)
  | 'false_positive' // Not a real issue (requires approval)
  | 'accepted' // Risk accepted (requires approval, has expiration)
  | 'duplicate' // Linked to another finding
  // Pentest pre-publication (source='pentest'), hidden from dashboards
  | 'draft' // Pentester drafting
  | 'in_review' // Peer reviewing

export type StatusCategory = 'open' | 'in_progress' | 'closed'

export type StatusIconKey =
  | 'dashed'
  | 'ring-dot'
  | 'half'
  | 'three-quarter'
  | 'check'
  | 'slashed'
  | 'eye'
  | 'copy'
  | 'shield-alert'

export interface StatusConfig {
  /** English label; the localised one is `labelKey` in the i18n dictionaries. */
  label: string
  labelKey: string
  /** Workflow category tint of the lozenge (see lib/status-colors.ts). */
  tone: StatusTone
  /** Progression icon key, rendered by FindingStatusBadge. */
  icon: StatusIconKey
  category: StatusCategory
  requiresApproval?: boolean
  showExpiration?: boolean
}

/**
 * Status colour follows the workflow category (`tone`), never one hue per
 * status: severity hues belong to severity, priority has its own violet box,
 * teal is the act-here accent.
 */
export const FINDING_STATUS_CONFIG: Record<FindingStatus, StatusConfig> = {
  new: {
    label: 'New',
    labelKey: 'findings.status.new',
    tone: 'triage',
    icon: 'dashed',
    category: 'open',
  },
  confirmed: {
    label: 'Confirmed',
    labelKey: 'findings.status.confirmed',
    tone: 'open',
    icon: 'ring-dot',
    category: 'open',
  },
  in_progress: {
    label: 'In progress',
    labelKey: 'findings.status.in_progress',
    tone: 'progress',
    icon: 'half',
    category: 'in_progress',
  },
  fix_applied: {
    label: 'Fix applied',
    labelKey: 'findings.status.fix_applied',
    tone: 'progress',
    icon: 'three-quarter',
    category: 'in_progress',
  },
  resolved: {
    label: 'Resolved',
    labelKey: 'findings.status.resolved',
    tone: 'resolved',
    icon: 'check',
    category: 'closed',
  },
  false_positive: {
    label: 'False positive',
    labelKey: 'findings.status.false_positive',
    tone: 'closed',
    icon: 'slashed',
    category: 'closed',
    requiresApproval: true,
  },
  accepted: {
    label: 'Risk accepted',
    labelKey: 'findings.status.accepted',
    tone: 'accepted',
    icon: 'shield-alert',
    category: 'closed',
    requiresApproval: true,
    showExpiration: true,
  },
  duplicate: {
    label: 'Duplicate',
    labelKey: 'findings.status.duplicate',
    tone: 'closed',
    icon: 'copy',
    category: 'closed',
  },
  // Pentest pre-publication
  draft: {
    label: 'Draft',
    labelKey: 'findings.status.draft',
    tone: 'triage',
    icon: 'dashed',
    category: 'open',
  },
  in_review: {
    label: 'In review',
    labelKey: 'findings.status.in_review',
    tone: 'triage',
    icon: 'eye',
    category: 'open',
  },
}

// The status moves of a finding are the API's (its transition engine):
// GET /api/v1/findings/{id}/transitions, through useFindingTransitions. The
// console keeps no copy of the rules.

/** Every finding status, in lifecycle order. */
export const ALL_FINDING_STATUSES: FindingStatus[] = Object.keys(
  FINDING_STATUS_CONFIG
) as FindingStatus[]

/** The statuses of a category, in lifecycle order: the findings filter groups by these. */
export function findingStatusesInCategory(category: StatusCategory): FindingStatus[] {
  return ALL_FINDING_STATUSES.filter((s) => FINDING_STATUS_CONFIG[s].category === category)
}

/** True for a value the API accepts as a finding status. */
export function isFindingStatus(value: string): value is FindingStatus {
  return Object.prototype.hasOwnProperty.call(FINDING_STATUS_CONFIG, value)
}

/**
 * Check if a status requires approval to transition to
 */
export function requiresApproval(status: FindingStatus): boolean {
  return status === 'false_positive' || status === 'accepted'
}

// ============================================
// SEVERITY
// ============================================

const softSeverityStyles = severityStyleParts

export const SEVERITY_CONFIG: Record<
  Severity,
  {
    label: string
    color: string
    bgColor: string
    textColor: string
    cvssRange: string
  }
> = {
  critical: { label: 'Critical', ...softSeverityStyles('critical'), cvssRange: '9.0 - 10.0' },
  high: { label: 'High', ...softSeverityStyles('high'), cvssRange: '7.0 - 8.9' },
  medium: { label: 'Medium', ...softSeverityStyles('medium'), cvssRange: '4.0 - 6.9' },
  low: { label: 'Low', ...softSeverityStyles('low'), cvssRange: '0.1 - 3.9' },
  info: { label: 'Informational', ...softSeverityStyles('info'), cvssRange: '0' },
  // `Severity` carries an extra `none` key with no palette entry — reuse `info`.
  none: { label: 'None', ...softSeverityStyles('info'), cvssRange: '0' },
}

// ============================================
// PRIORITY CLASS (RFC-004)
// ============================================
// The remediation window of each class is the organization's SLA policy,
// read from the API (features/sla PriorityClassSla); it is not kept here.

export type { PriorityClass }

/**
 * Label and meaning of each class. Colour is not here: it is the one priority
 * token set in `@/lib/priority-colors` (rendered by `PriorityBadge`).
 */
export const PRIORITY_CLASS_CONFIG: Record<
  PriorityClass,
  {
    label: string
    description: string
  }
> = {
  P0: { label: 'P0', description: 'Immediate — actively exploited, reachable' },
  P1: { label: 'P1', description: 'Urgent — high exploit probability, reachable' },
  P2: { label: 'P2', description: 'Scheduled — moderate risk or compensating controls' },
  P3: { label: 'P3', description: 'Track — low risk, fix opportunistically' },
}

// ============================================
// USER
// ============================================

export type UserRole = 'admin' | 'analyst' | 'developer' | 'viewer'

export interface FindingUser {
  id: string
  name: string
  email: string
  avatar?: string
  role: UserRole
}

// ============================================
// AFFECTED ASSET
// ============================================

export type AssetType = 'domain' | 'website' | 'service' | 'ip' | 'repository' | 'cloud' | 'target'

export interface AffectedAsset {
  id: string
  type: AssetType
  name: string
  url?: string
  /** The asset's business criticality (none = Not rated). */
  criticality?: CriticalityLevel
  /** public | restricted | private | isolated | unknown (detail page only). */
  exposure?: string
  isInternetAccessible?: boolean
  isCrownJewel?: boolean
}

/** The package an SCA finding is about (detail page only). */
export interface FindingComponent {
  /** The package's page: /components/{packageId}. */
  packageId?: string
  name: string
  version: string
  ecosystem: string
  purl?: string
  license?: string
  /** The version to upgrade to, picked by the API. */
  fixedIn?: string
  /** fixedIn is on a newer major line: a likely breaking upgrade. */
  fixedInMajor?: boolean
  /** Every version that fixes it, one per release line. */
  fixedVersions?: string[]
  /** direct | transitive | …; undefined when unknown. */
  dependencyType?: string
  manifestFile?: string
  /** The package's first line in manifestFile, when the scanner reported it. */
  manifestLine?: number
  /** Transitive: package ids from the direct dependency to this package. */
  dependencyPath?: string[]
}

/** A branch a finding was seen on (detail only). */
export interface FindingBranchSighting {
  name: string
  isDefault: boolean
  isProtected?: boolean
  status: string
  state?: 'open' | 'fixed' | 'not_scanned'
  resolvedAt?: string
  firstSeenAt: string
  lastSeenAt: string
  firstCommit?: string
  lastCommit?: string
}

/** A CI run that reported a finding (detail only, for people who may see CI runs). */
export interface FindingRunSighting {
  id: string
  provider: string
  externalRunId?: string
  pipelineUrl?: string
  branch?: string
  commitSha?: string
  pullRequest?: string
  isDefaultBranch: boolean
  createdAt: string
}

/** Where and when a finding was seen. */
export interface FindingProvenance {
  firstDetectedBranch?: string
  firstDetectedCommit?: string
  lastSeenBranch?: string
  lastSeenCommit?: string
  lastSeenTool?: string
  staleAfterDays?: number
  branches: FindingBranchSighting[]
  runs: FindingRunSighting[]
  firstRun?: FindingRunSighting
}

/** Vulnerability intelligence with sources and freshness (detail only). */
export interface FindingIntel {
  cvssSource?: string
  publishedAt?: string
  modifiedAt?: string
  references: string[]
  epssDate?: string
  kevDateAdded?: string
  kevRansomware?: boolean
}

/** One open finding of a package fix plan. */
export interface FindingFixPlanItem {
  id: string
  title: string
  severity: string
  cveId?: string
}

/** Which upgrade of the package fixes what on this asset (detail only). */
export interface FindingFixPlan {
  targetVersion?: string
  majorUpgrade: boolean
  openFindings: number
  resolvesCount: number
  truncated: boolean
  resolves: FindingFixPlanItem[]
  remaining: FindingFixPlanItem[]
  /** Fixes every finding with a known fix, when targetVersion does not. */
  completeVersion?: string
  completeMajor?: boolean
  completeResolves?: number
}

/** The CVE record the finding is an instance of (detail page only). */
export interface FindingAdvisory {
  cveId: string
  title?: string
  description?: string
  cvss?: number
  cvssVector?: string
  epssScore?: number
  /** 0–100 */
  epssPercentile?: number
  exploitAvailable: boolean
  exploitMaturity?: string
  kev?: { dateAdded: string; dueDate: string; ransomwareUse?: string; isPastDue: boolean }
  fixedVersions: string[]
  references: { type: string; url: string }[]
  publishedAt?: string
}

// ============================================
// EVIDENCE
// ============================================

export type EvidenceType = 'screenshot' | 'video' | 'log' | 'request' | 'response' | 'code' | 'file'

export interface Evidence {
  id: string
  type: EvidenceType
  title: string
  content: string // URL or base64 or text
  mimeType?: string
  createdAt: string
  createdBy: FindingUser
}

export const EVIDENCE_TYPE_CONFIG: Record<EvidenceType, { label: string; icon: string }> = {
  screenshot: { label: 'Screenshot', icon: 'image' },
  video: { label: 'Video', icon: 'video' },
  log: { label: 'Log Entry', icon: 'file-text' },
  request: { label: 'HTTP Request', icon: 'arrow-up-right' },
  response: { label: 'HTTP Response', icon: 'arrow-down-left' },
  code: { label: 'Code/Payload', icon: 'code' },
  file: { label: 'File', icon: 'paperclip' },
}

// ============================================
// REMEDIATION
// ============================================

export type RemediationStepStatus = 'pending' | 'in_progress' | 'completed'

export interface RemediationStep {
  id: string
  description: string
  status: RemediationStepStatus
  completedBy?: FindingUser
  completedAt?: string
}

export interface Remediation {
  description: string
  steps: RemediationStep[]
  references: string[]
  deadline?: string
  progress: number // 0-100
}

// ============================================
// ACTIVITY
// ============================================

export type ActivityType =
  | 'created'
  | 'ai_triage'
  | 'ai_triage_requested'
  | 'ai_triage_failed'
  | 'status_changed'
  | 'severity_changed'
  | 'assigned'
  | 'unassigned'
  | 'reviewer_set'
  | 'reviewer_cleared'
  | 'comment'
  | 'internal_note'
  | 'evidence_added'
  | 'remediation_started'
  | 'remediation_updated'
  | 'verified'
  | 'reopened'
  | 'linked'
  | 'duplicate_marked'
  | 'false_positive_marked'

export interface Attachment {
  id: string
  filename: string
  url: string
  size: number
  mimeType: string
}

export interface Reaction {
  emoji: string
  users: FindingUser[]
  count: number
}

export interface Activity {
  id: string
  type: ActivityType
  actor: FindingUser | 'system' | 'ai'
  content?: string
  metadata?: Record<string, unknown>
  /** The AI or API key that did it, from the server; absent for a person's own act. */
  via?: ApiVia

  // For status/severity changes
  previousValue?: string
  newValue?: string
  reason?: string

  // For comments
  isInternal?: boolean
  attachments?: Attachment[]
  reactions?: Reaction[]
  replies?: Activity[]

  // Timestamps
  createdAt: string
  editedAt?: string
}

export const ACTIVITY_TYPE_CONFIG: Record<
  ActivityType,
  { label: string; icon: string; color: string }
> = {
  created: {
    label: 'Created',
    icon: 'plus-circle',
    color: 'text-blue-400',
  },
  ai_triage: {
    label: 'AI Analysis',
    icon: 'bot',
    color: 'text-purple-400',
  },
  ai_triage_requested: {
    label: 'AI Analysis Requested',
    icon: 'bot',
    color: 'text-purple-400',
  },
  ai_triage_failed: {
    label: 'AI Analysis Failed',
    icon: 'bot',
    color: 'text-red-400',
  },
  status_changed: {
    label: 'Status Changed',
    icon: 'arrow-right-left',
    color: 'text-yellow-400',
  },
  severity_changed: {
    label: 'Severity Changed',
    icon: 'gauge',
    color: 'text-orange-400',
  },
  assigned: {
    label: 'Assigned',
    icon: 'user-plus',
    color: 'text-green-400',
  },
  unassigned: {
    label: 'Unassigned',
    icon: 'user-minus',
    color: 'text-gray-400',
  },
  reviewer_set: {
    label: 'Reviewer set',
    icon: 'user-plus',
    color: 'text-success',
  },
  reviewer_cleared: {
    label: 'Reviewer cleared',
    icon: 'user-minus',
    color: 'text-muted-foreground',
  },
  comment: {
    label: 'Comment',
    icon: 'message-square',
    color: 'text-blue-400',
  },
  internal_note: {
    label: 'Internal Note',
    icon: 'lock',
    color: 'text-amber-400',
  },
  evidence_added: {
    label: 'Evidence Added',
    icon: 'file-plus',
    color: 'text-green-400',
  },
  remediation_started: {
    label: 'Remediation Started',
    icon: 'wrench',
    color: 'text-blue-400',
  },
  remediation_updated: {
    label: 'Remediation Updated',
    icon: 'refresh-cw',
    color: 'text-blue-400',
  },
  verified: {
    label: 'Retest verified',
    icon: 'shield-check',
    color: 'text-green-400',
  },
  reopened: {
    label: 'Reopened',
    icon: 'rotate-ccw',
    color: 'text-orange-400',
  },
  linked: {
    label: 'Linked',
    icon: 'link',
    color: 'text-blue-400',
  },
  duplicate_marked: {
    label: 'Marked Duplicate',
    icon: 'copy',
    color: 'text-orange-400',
  },
  false_positive_marked: {
    label: 'Marked False Positive',
    icon: 'x-circle',
    color: 'text-red-400',
  },
}

// ============================================
// AI TRIAGE
// ============================================

export interface AITriageResult {
  risk: Severity
  cvss: number
  exploitability: 'none' | 'low' | 'medium' | 'high' | 'critical'
  affectedAssets: number
  summary: string
  recommendations: string[]
  references: string[]
}

// ============================================
// RELATED FINDING
// ============================================

export interface RelatedFinding {
  id: string
  title: string
  severity: Severity
  status: FindingStatus
  assetName: string
  similarity?: number // percentage
  linkType?: 'similar' | 'related' | 'duplicate'
}

// ============================================
// MAIN FINDING MODEL
// ============================================

export type FindingSource =
  // Automated scanning tools (AppSec)
  | 'sast' // Static Application Security Testing (Semgrep, CodeQL, SonarQube)
  | 'dast' // Dynamic Application Security Testing (ZAP, Burp, Nuclei)
  | 'sca' // Software Composition Analysis (Trivy, Grype)
  | 'secret' // Secret detection (Betterleaks, Trufflehog)
  | 'iac' // Infrastructure as Code scanning (Checkov, Tfsec, Kics)
  | 'container' // Container image scanning
  // Cloud & Infrastructure security
  | 'cspm' // Cloud Security Posture Management (cloud posture scanners)
  | 'easm' // External Attack Surface Management (ProjectDiscovery and external data sources)
  // Runtime & Production
  | 'rasp' // Runtime Application Self-Protection
  | 'waf' // Web Application Firewall findings
  | 'siem' // SIEM/Log analysis findings
  // Manual/human sources
  | 'manual' // Manual code review or ad-hoc discovery
  | 'pentest' // Penetration testing engagement
  | 'bug_bounty' // Bug bounty program submission
  | 'red_team' // Red team exercise
  | 'audit' // Internal or external audit
  | 'incident' // Follow-up of a security incident
  // External sources
  | 'external' // Imported from external tools/systems
  | 'threat_intel' // Threat intelligence feeds
  | 'vendor' // Vendor security assessments/third-party audits

export interface Finding {
  id: string
  title: string
  /** The raw finding message (the title falls back to it; a SAST title reads from it). */
  message?: string
  description: string
  severity: Severity
  status: FindingStatus

  // Finding Type (discriminator for specialized fields)
  findingType?: FindingType

  // Technical Details
  /** The CVSS base score to show for the finding: its own, else its CVE's. */
  cvss?: number
  /** The score reported for the finding itself; undefined when only its CVE has one. */
  cvssOwn?: number
  cvssVector?: string
  cve?: string
  cwe?: string
  owasp?: string
  tags?: string[]

  // Where: the asset and the place on it (see findingLocation)
  location?: FindingLocation

  // Location Info (file path, line numbers)
  filePath?: string
  startLine?: number
  endLine?: number
  startColumn?: number
  endColumn?: number

  // Repository Info (for linking to source code)
  repositoryUrl?: string // Repository web URL (e.g., https://github.com/org/repo)
  branch?: string // Branch name
  commitSha?: string // Commit SHA for precise linking

  // Scanner/Tool Info
  ruleId?: string
  ruleName?: string
  toolName?: string
  toolVersion?: string

  // Code snippet
  snippet?: string
  contextSnippet?: string
  contextStartLine?: number

  // Affected Assets
  assets: AffectedAsset[]

  // Evidence
  evidence: Evidence[]

  // Remediation
  remediation: Remediation

  // Assignment
  assignee?: FindingUser
  team?: string

  // Metadata
  source: FindingSource
  scanner?: string
  scanId?: string

  // Relations
  duplicateOf?: string
  relatedFindings: string[]
  remediationTaskId?: string

  // Timestamps
  discoveredAt: string
  /** When it was closed (any closed status, not only resolved). */
  resolvedAt?: string
  /** The person who closed it, by id: never shown; empty for a machine. */
  resolvedBy?: string
  /** Who checks it; absent when nobody does (or for a reader who may not know). */
  reviewer?: { id: string; name: string; able: boolean }
  /** The last triage decision a person made; absent while the finding is new. */
  triage?: { id: string; name: string; at?: string; decision?: string; via?: ApiVia }
  /** Who took the later steps since the last reopen. */
  steps?: ApiFindingSteps
  /** When an accepted risk ends and the finding reopens (accepted only). */
  acceptanceExpiresAt?: string
  /** Why it is closed (lib/closure.ts); absent while open. */
  closureReason?: string
  /** What the person who closed it wrote (the closure note); absent while open. */
  closeNote?: string
  /** The organization's sub-status inside the status; absent: the status itself. */
  subStatusId?: string
  /** Longest risk acceptance for this finding's priority, in days (server rule). */
  maxAcceptanceDays?: number
  /** How a resolve was proven. */
  verification?: string
  /** present or stale (no longer reported, not fixed). */
  observation?: 'present' | 'stale'
  /** Latest re-check verdict. */
  validation?: 'reproducible' | 'not_reproducible'
  verifiedAt?: string
  createdAt: string
  updatedAt: string
  /** Version of the stored finding this copy was read at (If-Match on writes). */
  rowVersion?: number

  // Extended: Risk Assessment
  isTriaged?: boolean
  confidence?: number // 0-100
  impact?: string // high/medium/low
  likelihood?: string // high/medium/low
  rank?: number // priority score
  /** Who it waits for: check, fix, approver, platform or none (lib/finding-turn.ts). */
  turn?: string
  slaStatus?: string // on_track | warning | overdue | exceeded | not_applicable
  slaDeadline?: string // ISO timestamp of the remediation deadline (nullable)
  /** The deadline was shortened by the SLA policy's known exploited (KEV) cap. */
  slaKevCapped?: boolean
  /** Why the deadline is the date it is (detail page only). */
  slaBasis?: ApiSlaBasis

  // Threat Intel Enrichment (RFC-004)
  epssScore?: number
  epssPercentile?: number
  isInKev?: boolean
  kevDueDate?: string
  /** CISA marks the KEV entry as used in known ransomware campaigns. */
  kevRansomware?: boolean
  /**
   * Exploitation evidence from the vulnerability feed (CISA SSVC), kept apart
   * from the scanner's own exploit verdict (scannerFacts.exploitAvailable).
   */
  exploitFeed?: FindingExploitFeed

  // Priority Classification (RFC-004)
  priorityClass?: PriorityClass
  priorityClassReason?: string
  priorityClassOverride?: boolean
  isReachable?: boolean
  reachableFromCount?: number
  isInternetAccessible?: boolean

  // Severity provenance: what the tools reported, the analyst's override
  // (severity is the effective value) and a downgrade waiting for approval.
  sourceSeverity?: string
  severityOverride?: import('../api/finding-api.types').ApiSeverityOverride
  pendingSeverityRequest?: import('../api/finding-api.types').ApiSeverityRequest

  // Extended: Security Context
  exposureVector?: string // network/local/adjacent/physical
  isNetworkAccessible?: boolean
  attackPrerequisites?: string
  dataExposureRisk?: string // critical/high/medium/low
  reputationalImpact?: boolean
  complianceImpact?: string[] // ["PCI-DSS", "SOC2"]

  // Extended: Classification
  vulnerabilityClass?: string[] // ["SQL Injection", "Injection"]
  baselineState?: string // new/existing/unchanged
  kind?: string // fail/pass/warning

  // Extended: Remediation Info
  remediationType?: string // patch/config/code
  estimatedFixTime?: number // minutes
  fixComplexity?: string // simple/moderate/complex
  remedyAvailable?: boolean

  // Auto-fix fields (from scanner)
  fixCode?: string // Actual code fix from scanner (e.g., Semgrep fix)
  fixRegex?: {
    // Regex-based fix pattern
    regex: string
    replacement: string
    count?: number // 0 = replace all
  }

  // Full remediation JSONB from API
  apiRemediation?: {
    recommendation?: string
    fix_code?: string
    fix_regex?: {
      regex: string
      replacement: string
      count?: number
    }
    steps?: string[]
    references?: string[]
    effort?: string // trivial, low, medium, high
    fix_available?: boolean
    auto_fixable?: boolean
    // CTEM Mobilization: engineering-grade work-item fields
    preferred_fix?: string
    alternative_fixes?: string[]
    verification_method?: string
    success_criteria?: string // definition of done
  }

  // Extended: Tracking
  workItemUris?: string[] // linked issues
  occurrenceCount?: number
  /** Sightings since the finding was decided (not a real issue, accepted risk, duplicate). */
  decisionSeenCount?: number
  /** The last of those sightings (ISO time). */
  decisionLastSeenAt?: string
  duplicateCount?: number
  /** Findings marked as duplicates of this one that the viewer can read. */
  duplicatesMarked?: number
  lastSeenAt?: string
  lastChange?: ApiFindingLastChange
  correlationId?: string // for grouping related findings

  // Extended: Technical context
  stacks?: Array<{
    message?: string
    frames?: Array<{
      location?: {
        // Backend format (snake_case)
        path?: string
        start_line?: number
        start_column?: number
        message?: string
      }
      module?: string
      thread_id?: number
    }>
  }>
  relatedLocations?: Array<{
    // Backend format (snake_case)
    id?: number // Optional index for display
    path?: string
    start_line?: number
    end_line?: number
    start_column?: number
    end_column?: number
    message?: string
    snippet?: string
    context_snippet?: string
    branch?: string
    commit_sha?: string
  }>
  attachments?: Array<{
    type?: 'evidence' | 'screenshot' | 'document' | 'reference' | 'code' | 'other'
    description?: string
    artifact_location?: {
      uri?: string
      uri_base_id?: string
    }
  }>

  // Data Flow (Attack Path / Taint Tracking)
  hasDataFlow?: boolean // Lightweight flag for list views
  branchOnly?: boolean // Seen only on a feature branch; not counted as exposure
  assetOutOfScope?: boolean // Hidden: its asset is not ours, retired or archived
  /** Automatic closes undone because a scan found it again. */
  seenAgainCount?: number
  verificationState?: string // held: matched on an answer that may not be the application's
  holdReasons?: string[]
  /** An exception matches this open finding, but too few people approved it. */
  approvalShort?: { ruleName?: string; has: string; needs: string }
  assetOutOfScopeKind?: string // Why its asset is out of scope; do_not_scan hides nothing
  dataFlow?: DataFlow // Full data when fetching single finding

  // Type-specific details (based on findingType)
  secretDetails?: SecretDetails
  secretFacts?: SecretFacts
  complianceDetails?: ComplianceDetails
  web3Details?: Web3Details
  misconfigDetails?: MisconfigurationDetails

  // Raw scanner metadata (JSONB)
  metadata?: Record<string, unknown>
}

// ============================================
// FINDING TYPE (Discriminator)
// ============================================

/**
 * Finding type discriminator - determines specialized fields and fingerprint strategy
 */
export type FindingType =
  | 'vulnerability' // SAST, SCA, DAST findings
  | 'secret' // Secret detection (Betterleaks, Trufflehog)
  | 'misconfiguration' // IaC findings (Checkov, Trivy-config)
  | 'compliance' // Compliance framework violations
  | 'web3' // Smart contract findings

export const FINDING_TYPE_CONFIG: Record<
  FindingType,
  { label: string; icon: string; color: string; bgColor: string }
> = {
  vulnerability: {
    label: 'Vulnerability',
    icon: 'bug',
    color: 'text-red-400',
    bgColor: 'bg-red-500/20',
  },
  secret: {
    label: 'Secret',
    icon: 'key',
    color: 'text-amber-400',
    bgColor: 'bg-amber-500/20',
  },
  misconfiguration: {
    label: 'Misconfiguration',
    icon: 'settings',
    color: 'text-orange-400',
    bgColor: 'bg-orange-500/20',
  },
  compliance: {
    label: 'Compliance',
    icon: 'shield-check',
    color: 'text-blue-400',
    bgColor: 'bg-blue-500/20',
  },
  web3: {
    label: 'Web3',
    icon: 'coins',
    color: 'text-purple-400',
    bgColor: 'bg-purple-500/20',
  },
}

// ============================================
// DATA FLOW (Taint Tracking / Attack Path)
// ============================================

/**
 * Location type in data flow trace
 */
export type DataFlowLocationType = 'source' | 'intermediate' | 'sink' | 'sanitizer'

/**
 * One step of a data flow trace (source, propagation, sanitizer or sink)
 */
export interface DataFlowLocation {
  /** File path, relative to the repository */
  path?: string
  /** Line number (1-indexed) */
  line?: number
  endLine?: number
  /** Column number (1-indexed) */
  column?: number
  /** Last column (1-based, one past the last character) on the end line */
  endColumn?: number
  /** Code at this step */
  content?: string
  /** The lines around the step; line 1 is file line contextStartLine */
  contextSnippet?: string
  contextStartLine?: number
  /** Variable or expression being tracked, or the scanner's step message */
  label?: string
  /** Step index in the flow */
  index?: number
  /** Role of the step */
  type: DataFlowLocationType
  /** Function containing this step */
  functionName?: string
  /** Class containing this step */
  className?: string
}

/**
 * Data flow trace: how tainted data travels from a source to the sink
 */
export interface DataFlow {
  /** The steps of the primary trace, in order from the source to the sink */
  steps: DataFlowLocation[]
  /** The commit the trace was reported for, when the report named one */
  commitSha?: string
}

export const DATA_FLOW_LOCATION_CONFIG: Record<
  DataFlowLocationType,
  { labelKey: string; icon: string; color: string; bgColor: string }
> = {
  source: {
    labelKey: 'findings.dataFlow.type.source',
    icon: 'log-in',
    color: 'text-blue-400',
    bgColor: 'bg-blue-500/20',
  },
  intermediate: {
    labelKey: 'findings.dataFlow.type.intermediate',
    icon: 'arrow-right',
    color: 'text-yellow-400',
    bgColor: 'bg-yellow-500/20',
  },
  sink: {
    labelKey: 'findings.dataFlow.type.sink',
    icon: 'alert-triangle',
    color: 'text-red-400',
    bgColor: 'bg-red-500/20',
  },
  sanitizer: {
    labelKey: 'findings.dataFlow.type.sanitizer',
    icon: 'shield',
    color: 'text-green-400',
    bgColor: 'bg-green-500/20',
  },
}

// ============================================
// SECRET DETAILS (when findingType === 'secret')
// ============================================

export type SecretType =
  | 'api_key'
  | 'password'
  | 'token'
  | 'certificate'
  | 'private_key'
  | 'oauth'
  | 'jwt'
  | 'ssh_key'
  | 'aws_key'
  | 'gcp_key'
  | 'azure_key'
  | 'generic_secret'
  | 'database_credential'
  | 'encryption_key'

/** What is known about a secret without giving any of it away. */
export interface SecretFacts {
  length?: number // 16 or more
  shortLength?: boolean // under 16 characters
  keyLines?: number
  passphrase?: boolean
  placeholder?: boolean
  /** How the lines around it were read: around, whole_file, off, not_in_files, unreadable. */
  lines?: string
  linesCommit?: string
}

export interface SecretDetails {
  secretType?: SecretType
  service?: string // aws, github, stripe, etc.
  maskedValue?: string // First/last chars visible
  valid?: boolean // Is secret still valid
  revoked?: boolean // Has been revoked
  entropy?: number // Shannon entropy
  scopes?: string[] // API permissions
  expiresAt?: string
  rotationDueAt?: string
  ageInDays?: number
  commitCount?: number
  inHistoryOnly?: boolean // Only found in git history, not current HEAD
  verifiedAt?: string
}

// ============================================
// COMPLIANCE DETAILS (when findingType === 'compliance')
// ============================================

export type ComplianceFramework =
  'pci-dss' | 'hipaa' | 'soc2' | 'cis' | 'nist' | 'iso27001' | 'gdpr' | 'fedramp'

export type ComplianceResult = 'pass' | 'fail' | 'manual' | 'not_applicable'

/** PASSED / FAILED / … as a benchmark audit reports it. */
export type ComplianceOutcome = 'PASSED' | 'FAILED' | 'WARNING' | 'ERROR' | 'SKIPPED'

/** One sub-check of a check that needs several conditions to pass. */
export interface ComplianceSubCheck {
  outcome: ComplianceOutcome
  name: string
  /** The file the sub-check read, when it names one. */
  file?: string
  /** The expression the file or the output had to match. */
  expect?: string
  /** What the sub-check found (the matched lines or the command output). */
  detail: string
}

export interface ComplianceDetails {
  framework?: ComplianceFramework
  frameworkVersion?: string
  controlId?: string
  controlName?: string
  controlDescription?: string
  result?: ComplianceResult
  section?: string
}

// ============================================
// WEB3 DETAILS (when findingType === 'web3')
// ============================================

export interface Web3Details {
  chain?: string // ethereum, bsc, polygon
  chainId?: number
  contractAddress?: string
  swcId?: string // SWC-107, SWC-101
  functionSignature?: string // e.g. withdraw(uint256)
  txHash?: string
  functionSelector?: string // e.g. 0x2e1a7d4d
  bytecodeOffset?: number
}

// ============================================
// MISCONFIGURATION DETAILS (when findingType === 'misconfiguration')
// ============================================

export interface MisconfigurationDetails {
  policyId?: string
  policyName?: string
  resourceType?: string
  resourceName?: string
  resourcePath?: string
  expected?: string
  actual?: string
  cause?: string
}

// ============================================
// FINDING DETAIL (Extended for detail page)
// ============================================

/** Scanner facts kept since research 17 R2 / research 24 P0-2 (display only). */
/** The vulnerability feed's exploitation value for the finding's CVE. */
export interface FindingExploitFeed {
  /** none, poc (public proof of concept) or active (exploited in the wild). */
  exploitation: 'none' | 'poc' | 'active'
  /** Where it came from, e.g. cisa_ssvc. */
  source: string
  /** Publisher date of the value. */
  at?: string
}

export interface FindingScannerFacts {
  family?: string
  /** Tenable VPR: an input shown for reference, never part of P0-P3 (C10). */
  vprScore?: number
  cvssVersion?: string
  cvssV2Vector?: string
  cvssV3Vector?: string
  /** Every CVE the scanner named on this finding, primary first. */
  cveIds: string[]
  patchPublishedAt?: string
  exploitAvailable?: boolean
  networkPort?: number
  networkTransport?: string
  networkService?: string
}

/** The scanner's output for the finding: attacker-influenced plain text. */
export interface FindingScannerOutput {
  text: string
  updatedAt?: string
  truncated: boolean
}

/** One score with where it came from (CTIS 1.4 scores). */
export interface FindingSourceScore {
  system: string
  version?: string
  vector?: string
  value?: number
  label?: string
  source?: string
  asOf?: string
}

/**
 * What the finding's source knew, as of its latest sighting (CTIS 1.4):
 * native identity, every score with its source, typed vulnerability ids, the
 * source's own lifecycle, fix metadata, the latest VEX statement and unmapped
 * source fields. Every value is producer-supplied: render it as text only.
 */
export interface FindingSourceData {
  native?: {
    scheme?: string
    vulnId?: string
    instanceId?: string
    family?: string
    severity?: string
    status?: string
    detectionType?: string
    credentialed?: boolean
    rawRef?: string
  }
  scores: FindingSourceScore[]
  vulnerabilityIds: { type: string; id: string; source?: string }[]
  lifecycle?: {
    firstFound?: string
    lastFound?: string
    lastFixed?: string
    timesFound?: number
    state?: string
  }
  solution?: {
    type?: string
    patchPublishedAt?: string
    advisories: { id?: string; url?: string; source?: string }[]
  }
  vex?: {
    status: string
    justification?: string
    statement?: string
    source?: string
    asOf?: string
  }
  sourceExtra: [string, string][]
  /** The detection rule (template) as the content pack names it; never a sensor path. */
  rule?: {
    pack?: string
    version?: string
    path?: string
    /** platform | tenant (the organization's own rules) */
    source?: 'platform' | 'tenant'
    template_id?: string
    template_name?: string
    template_version?: string
  }
  locationKey?: string
}

/** One service a version-match finding is observed on, with its own state. */
export interface FindingServiceLocation {
  assetId: string
  assetName: string
  /** Scheme (or transport) and port: "https:443". */
  label: string
  state: 'affected' | 'fixed' | 'not_affected'
  stateAt: string
  version?: string
  lastSeenAt: string
}

export interface FindingDetail extends Finding {
  activities: Activity[]
  /** Version-match findings: the services of the host it is observed on. */
  locations?: FindingServiceLocation[]
  scannerFacts?: FindingScannerFacts
  scannerOutput?: FindingScannerOutput
  sourceData?: FindingSourceData
  /** The affected package, for SCA / container findings. */
  component?: FindingComponent
  /** Where and when it was seen: branches, commits, CI runs. */
  provenance?: FindingProvenance
  /** The package's upgrade plan on this asset. */
  packageFix?: FindingFixPlan
  /** Advisory facts and feed dates. */
  intel?: FindingIntel
  /** The CVE record, when the finding is an instance of one. */
  advisory?: FindingAdvisory
  commentsCount?: number
  similarFindings?: RelatedFinding[]
  linkedFindings?: RelatedFinding[]
  sameCveFindings?: RelatedFinding[]
}

// ============================================
// STATISTICS
// ============================================

export interface FindingStats {
  total: number
  bySeverity: Record<Severity, number>
  byStatus: Record<FindingStatus, number>
  averageCvss: number
  overdueCount: number
  resolvedThisWeek: number
  newThisWeek: number
}

// ============================================
// APPROVAL TYPES
// ============================================

/**
 * Approval entity from API
 */
export interface ApiApproval {
  id: string
  tenant_id: string
  finding_id: string
  /** The finding's title (approval lists); absent when it no longer exists. */
  finding_title?: string
  requested_status: string
  /** Empty when a platform actor made the request (see requested_by_actor). */
  requested_by: string
  /**
   * The requester's display name (approval lists); absent for an actor
   * request and for a requester who is no longer a member.
   */
  requested_by_name?: string
  /**
   * Set (`ai_triage`) when AI triage proposed the change instead of a person.
   * Its justification is model output: show it as plain text only.
   */
  requested_by_actor?: string
  /**
   * The AI application that made the request over MCP for `requested_by`,
   * who therefore cannot approve it. Its justification is model output:
   * show it as plain text only.
   */
  requested_via?: string
  /**
   * What that application had read of the finding's evidence when it asked
   * for a false positive.
   */
  ai_read?: 'read' | 'read_suspicious' | 'none_stored' | 'not_available' | 'unknown'
  /** The AI agent, application or API key that made the request, and for whom. */
  via?: ApiVia
  justification: string
  /** The closure reason the request applies (absent on older requests). */
  closure_reason?: string
  approved_by?: string
  approved_at?: string
  rejected_by?: string
  rejected_at?: string
  rejection_reason?: string
  status: ApprovalStatus
  /** End of an accepted risk (accepted-risk requests only). */
  expires_at?: string
  /** The latest moment a pending request can be decided; it expires after. */
  decide_by?: string
  created_at: string
  /**
   * The sole member of the organization approved their own request
   * (authenticator code and a reason), not a second person.
   */
  self_approved?: boolean
  self_approval_reason?: string
  /**
   * One person decided this false positive alone under the organization's
   * false-positive approval level.
   */
  single_person?: boolean
  /**
   * The approval tier the policy gave the request (single, peer, security,
   * dual); absent on a request made before the policy or by an actor.
   */
  tier?: 'single' | 'peer' | 'security' | 'dual'
  risk_class?: 'standard' | 'high' | 'critical'
  /** People other than the requester who must sign off, and how many did. */
  approvals_required?: number
  approvals_collected?: number
  /**
   * Set when the request is a member of a group exception: it is decided
   * only with its group (approving it alone answers 409 BATCH_MEMBER).
   */
  batch_id?: string
  /** The finding's facts now (My Work queue lists, `?queue=`). */
  finding?: ApprovalFindingFacts
  /**
   * Approval-policy class reasons true for the finding now and not when the
   * request was made (`kev`, `severity_critical`, ...): queue lists, pending
   * requests only.
   */
  changed_since_request?: string[]
  /**
   * Why the request waits: the stable reason codes of the policy evaluation
   * stored on it (`fp_level`, `requester_owns_asset`, ...); empty when none.
   */
  policy_reasons?: string[]
  /**
   * How many people could sign the request off when it was made; null on a
   * request made before the count was kept.
   */
  eligible_approver_count?: number | null
  /**
   * The caller made this pending request (not part of a group) and is the
   * organization's only active person and its owner: they may approve it
   * themselves (POST /approvals/{id}/self-approve re-checks everything).
   */
  self_approval_available?: boolean
  /**
   * The caller asked through their own AI connection and the organization lets
   * one person decide: they may approve it themselves with the normal approve.
   */
  own_decision_available?: boolean
}

/** What an approver weighs at a glance (approval queue rows). */
export interface ApprovalFindingFacts {
  severity: string
  priority_class?: string
  kev: boolean
  epss?: number
  asset_name?: string
}

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'canceled' | 'expired'

/** Every approval status, in tab order. */
export const APPROVAL_STATUSES: readonly ApprovalStatus[] = [
  'pending',
  'approved',
  'rejected',
  'canceled',
  'expired',
]

export const APPROVAL_STATUS_CONFIG: Record<
  ApprovalStatus,
  { label: string; variant: 'warning' | 'success' | 'destructive' | 'secondary' }
> = {
  pending: { label: 'Pending', variant: 'warning' },
  approved: { label: 'Approved', variant: 'success' },
  rejected: { label: 'Rejected', variant: 'destructive' },
  canceled: { label: 'Withdrawn', variant: 'secondary' },
  expired: { label: 'Expired', variant: 'secondary' },
}
