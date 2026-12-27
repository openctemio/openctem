import type { WorkflowReadiness } from '@/features/scan-workflows/lib/readiness'
/**
 * Workflow API Types
 *
 * TypeScript types for Workflow Management (Workflow Orchestration)
 * Workflows are templates for multi-step scan workflows.
 */

// ============================================
// TRIGGER TYPES
// ============================================

import type { RunTask, RunTaskSummary, Schemas } from './generated'
import type { RunDispatch } from './scan-types'

export const SCAN_RUN_TRIGGERS = [
  'manual',
  'schedule',
  'webhook',
  'api',
  'on_asset_discovery',
  'automation',
  'system',
] as const
export type ScanWorkflowTriggerType = (typeof SCAN_RUN_TRIGGERS)[number]

// ============================================
// CONDITION TYPES
// ============================================

export const STEP_CONDITION_TYPES = [
  'always',
  'never',
  'asset_type',
  'expression',
  'step_result',
] as const
export type StepConditionType = (typeof STEP_CONDITION_TYPES)[number]

export const STEP_CONDITION_LABELS: Record<StepConditionType, string> = {
  always: 'Always Run',
  never: 'Never Run',
  asset_type: 'Asset Type Match',
  expression: 'Expression',
  step_result: 'Previous Step Result',
}

// ============================================
// RUN STATUS TYPES
// ============================================

export const SCAN_RUN_STATUSES = [
  'pending',
  'running',
  'completed',
  'partial',
  'failed',
  // Spelled as the API stores it (scanrun.RunStatusCanceled).
  'canceled',
  'timeout',
  // A trigger refused before anything was dispatched; refusal_code says why.
  'blocked',
] as const
export type ScanRunStatus = (typeof SCAN_RUN_STATUSES)[number]

export const SCAN_RUN_STATUS_LABELS: Record<ScanRunStatus, string> = {
  pending: 'Pending',
  running: 'Running',
  completed: 'Completed',
  partial: 'Partial',
  failed: 'Failed',
  canceled: 'Canceled',
  timeout: 'Timed out',
  blocked: 'Blocked',
}

export const STEP_RUN_STATUSES = [
  'pending',
  'queued',
  'running',
  'completed',
  'partial',
  'failed',
  'skipped',
  'canceled',
  'timeout',
] as const
export type StepRunStatus = (typeof STEP_RUN_STATUSES)[number]

// ============================================
// UI POSITION (for Visual Workflow Builder)
// ============================================

export interface UIPosition {
  x: number
  y: number
}

// ============================================
// STEP CONDITION
// ============================================

export interface StepCondition {
  type: StepConditionType
  value?: string
}

// ============================================
// SENSOR PREFERENCE
// ============================================

export const SCAN_WORKFLOW_SENSOR_PREFERENCES = ['auto', 'tenant', 'platform'] as const
export type ScanWorkflowSensorPreference = (typeof SCAN_WORKFLOW_SENSOR_PREFERENCES)[number]

// Display text: i18n keys scans.sensorPrefRun.<preference>.label / .description.

// ============================================
// SCAN_WORKFLOW SETTINGS
// ============================================

export interface ScanWorkflowSettings {
  max_parallel_steps: number
  fail_fast: boolean
  timeout_seconds: number
  sensor_preference?: ScanWorkflowSensorPreference
  /** Chained steps wait for their predecessors to finish (no stage streaming). */
  stage_barrier?: boolean
}

export const DEFAULT_SCAN_WORKFLOW_SETTINGS: ScanWorkflowSettings = {
  max_parallel_steps: 3,
  fail_fast: false,
  timeout_seconds: 3600,
  sensor_preference: 'auto',
}

// ============================================
// NODE TYPES (for Visual Builder)
// ============================================

export const SCAN_WORKFLOW_NODE_TYPES = [
  'scanner',
  'trigger',
  'condition',
  'action',
  'notification',
  'tool',
] as const
export type WorkflowNodeType = (typeof SCAN_WORKFLOW_NODE_TYPES)[number]

// ============================================
// SCAN_WORKFLOW STEP
// ============================================

export interface ScanWorkflowStep {
  id: string
  step_key: string
  name: string
  description?: string
  order: number
  ui_position: UIPosition
  node_type?: WorkflowNodeType // Visual builder node type
  tool?: string
  capabilities: string[]
  /** Tools to try, in order, when no tool is pinned (capability nodes). */
  prefer_tools?: string[]
  /** How the step picks its tool: pin (tool), prefer (prefer_tools) or auto. */
  tool_selection?: 'auto' | 'prefer' | 'pin'
  config?: Record<string, unknown>
  /** Depth policy: per-depth overlays of the capability's standard params, min depth. */
  run_policy?: Record<string, unknown>
  timeout_seconds?: number
  depends_on?: string[]
  condition?: StepCondition
  max_retries: number
  retry_delay_seconds: number
}

// ============================================
// SCAN_WORKFLOW TEMPLATE
// ============================================

export interface ScanWorkflow {
  /** With ?include=readiness: whether it can run for this organization now. */
  readiness?: WorkflowReadiness
  id: string
  tenant_id: string
  name: string
  description?: string
  version: number
  is_active: boolean
  is_system_template?: boolean
  settings: ScanWorkflowSettings
  tags?: string[]
  steps: ScanWorkflowStep[]
  // UI positions for visual builder Start/End nodes
  ui_start_position?: UIPosition
  ui_end_position?: UIPosition
  created_at: string
  updated_at: string
  created_by?: string
  /** A system workflow retired on purpose: no new scans or copies; superseded_by names its replacement. */
  is_retired?: boolean
  superseded_by?: WorkflowRef
  /** On a copy made from a retired system workflow (detail response only). */
  based_on_retired?: { id: string; name: string; superseded_by?: WorkflowRef }
}

export interface WorkflowRef {
  id: string
  name: string
}

// ============================================
// STEP RUN
// ============================================

export interface StepRun {
  id: string
  /** Absent once the step was removed from the workflow; the run keeps its key, name and tool. */
  step_id?: string
  step_key: string
  step_name?: string
  tool?: string
  /** The versioned capability the step ran (scan.ports@1). */
  capability?: string
  status: StepRunStatus
  started_at?: string
  completed_at?: string
  error_message?: string
  error_code?: string
  /** What can fix the error: config, scope, placement, policy, transient, tool, timeout or canceled. */
  error_class?: string
  findings_count: number
  attempt: number
  max_attempts: number
  /** What the sensor reported it ran the step with (sensor supplied, display only). */
  sensor_settings?: StepSensorSettings
}

/** One header the step's requests carried, or why one was not. */
export interface AppliedHeader {
  name: string
  value: string
  /** job, job_locked or sensor */
  source?: string
  applied: boolean
  reason?: string
}

/** What one task's requests were sent with (result metadata http_identity). */
export interface AppliedIdentity {
  tool?: string
  user_agent?: string
  user_agent_source?: string
  /** The rotation list size (0 or absent: one User-Agent). */
  user_agent_pool?: number
  user_agent_reason?: string
  headers?: AppliedHeader[]
  query?: { name: string; value: string; applied: boolean; reason?: string }
  required?: boolean
  /** tool or forwarder */
  carrier?: string
}

export interface StepSensorSettings {
  sent_with?: AppliedIdentity[]
}

// ============================================
// SCAN_WORKFLOW RUN
// ============================================

/**
 * A workflow run as GET /scan-runs and GET /scan-runs/{id} return it.
 * Scan runs are workflow runs: this is the one run type of the web (scan-types
 * re-exports it). List rows carry no step runs or tasks; the run read does.
 */
/** Who or what started a run (API RunTrigger). */
export interface RunTrigger {
  type:
    | 'user'
    | 'schedule'
    | 'automation'
    | 'policy'
    | 'api'
    | 'webhook'
    | 'asset_discovery'
    | 'system'
    | string
  /** The user, the automation, the scan (schedule) or the policy (coverage, enrichment). */
  id?: string
  /** The automation run that started it. */
  run_id?: string
  /** The automation step (node) that started it. */
  node_key?: string
  /** The user's display name, when known. */
  label?: string
}

/**
 * What a run is (API scan_runs.kind). A run that executes no scan workflow
 * (a retest) has no scan_workflow_id and names what it is about in subject.
 */
export type ScanRunKind =
  'scan' | 'quick' | 'retest' | 'validation' | 'test' | 'connector' | 'system'

/** Which policy set a run's deadline (scan_runs.deadline_reason). */
export type RunDeadlineReason =
  'scan_max_duration' | 'workflow_max_duration' | 'platform_cap' | 'work_estimate' | 'legacy'

export interface ScanRun {
  id: string
  tenant_id: string
  /** Empty for a run that executes no scan workflow (kind retest, ...). */
  scan_workflow_id?: string
  kind?: ScanRunKind
  /** What a run without a workflow is about, e.g. { finding_id, retest_id }. */
  subject?: Record<string, unknown>
  /** What a completed run concluded when that is more than "done" (retests). */
  result?: { kind: string; code?: string }
  asset_id?: string
  scan_id?: string
  /** The run's scan, named by the server on list rows (empty when deleted). */
  scan_name?: string
  /**
   * The platform policy that owns the run's scan (list rows only): the run
   * is read-only for people. Absent for a scan a person owns.
   */
  managed_by?: 'coverage' | 'enrichment' | 'web_verify'
  /** The probe ceiling the run started with (RFC-071); absent without one. */
  intensity?: 'passive' | 'active' | 'intrusive'
  trigger_type: ScanWorkflowTriggerType
  triggered_by?: string
  /** Display name of the user in triggered_by, when it is a user id (API fills it). */
  triggered_by_name?: string
  /** Who or what started the run, in one shape for every kind of run. */
  trigger?: RunTrigger
  status: ScanRunStatus
  /** The schedule occurrence this run serves (scheduled runs only); one run per occurrence. */
  scheduled_for?: string
  started_at?: string
  completed_at?: string
  /** When the run is settled if still open: a policy cap, fixed at start (RFC-046 §6.3). */
  deadline_at?: string
  /** Which policy set deadline_at. */
  deadline_reason?: RunDeadlineReason
  total_steps: number
  completed_steps: number
  failed_steps: number
  skipped_steps: number
  total_findings: number
  /** Targets no sensor could reach; the run still completes (a fact about the targets). */
  unreachable_target_count?: number
  /** Targets the sensor's local policy skipped; the run still completes. */
  skipped_target_count?: number
  /** Of the skipped targets, the names that no longer resolve (informational, never an error). */
  no_longer_resolve_count?: number
  /** The run's step runs (GET /scan-runs/{id} only). */
  scan_run_steps?: StepRun[]
  /** Target names left out because they are outside the reader's access. */
  names_hidden?: number
  /** Error texts and warnings are left out: the run has targets outside the reader's access. */
  text_hidden?: boolean
  error_message?: string
  /** Why a blocked run was refused (e.g. ALL_TARGETS_EXCLUDED, WILDCARD_TARGET). */
  refusal_code?: string
  created_at: string
  /** What the trigger dispatched (scope exclusions, zone routing). RFC-023. */
  dispatch?: RunDispatch
  /** Tasks (dispatched commands) by status, once the run has any. RFC-046. */
  task_summary?: RunTaskSummary
  /** The run's tasks, in dispatch order (GET /scan-runs/{id} only). */
  tasks?: RunTask[]
  /** True when the run has more tasks than `tasks` lists. */
  tasks_truncated?: boolean
  /** Continues the task list after `tasks` (GET /scan-runs/{id}/tasks?cursor=). */
  tasks_next_cursor?: string
  /** The targets that waited for their scan windows when the run started (RFC-067). */
  window_waits?: Schemas['internal_infra_http_handler.RunWindowWaitsResponse']
  /** The rule that chose assets for this run, as it was then (numbers only). */
  selection?: Schemas['internal_infra_http_handler.RunSelectionResponse']
  /** The split run this run is a zone run of (targets in several scan zones). */
  parent_run_id?: string
  /** A run split over scan zones: on the parent one group per zone, on a zone run its zone. */
  zone_split?: RunZoneSplit
}

/** One zone group of a workflow run split over scan zones. */
export interface RunZoneGroup {
  zone_id?: string
  /** Empty for the targets outside every scan zone. */
  zone_name?: string
  targets: number
  status: 'started' | 'refused'
  reason?: string
  run_id?: string
  run_status?: ScanRunStatus
  total_findings?: number
}

export interface RunZoneSplit {
  parent_run_id?: string
  zone_id?: string
  zone_name?: string
  part?: number
  parts?: number
  groups?: RunZoneGroup[]
}

// ============================================
// REQUEST TYPES
// ============================================

export interface CreateScanWorkflowRequest {
  name: string
  description?: string
  settings?: Partial<ScanWorkflowSettings>
  tags?: string[]
  steps: CreateStepRequest[]
  // UI positions for visual builder Start/End nodes
  ui_start_position?: UIPosition
  ui_end_position?: UIPosition
}

export interface CreateStepRequest {
  /**
   * Id of the existing step this entry is, when saving a whole workflow: the
   * step is updated in place and keeps its run history. Omit for a new step.
   */
  id?: string
  step_key: string
  name: string
  description?: string
  order?: number
  ui_position?: UIPosition
  tool?: string
  capabilities?: string[] // Optional - backend derives from tool if not provided
  prefer_tools?: string[]
  config?: Record<string, unknown>
  timeout_seconds?: number
  depends_on?: string[]
  condition?: StepCondition
  max_retries?: number
  retry_delay_seconds?: number
}

export interface UpdateScanWorkflowRequest {
  name?: string
  description?: string
  settings?: Partial<ScanWorkflowSettings>
  tags?: string[]
  steps?: CreateStepRequest[]
  // UI positions for visual builder Start/End nodes
  ui_start_position?: UIPosition
  ui_end_position?: UIPosition
}

export interface UpdateStepRequest {
  name?: string
  description?: string
  order?: number
  ui_position?: UIPosition
  tool?: string
  capabilities?: string[]
  config?: Record<string, unknown>
  timeout_seconds?: number
  depends_on?: string[]
  condition?: StepCondition
  max_retries?: number
  retry_delay_seconds?: number
}

export interface QuickScanRequest {
  /** Typed targets. At least one target or asset id. */
  targets?: string[]
  /** Inventory assets, each named by the server (scope-checked there). */
  asset_ids?: string[]
  scanner_name?: string
  workflow_id?: string
  /** auto (default), tenant or platform. */
  sensor_preference?: 'auto' | 'tenant' | 'platform'
  /** One of the organization's scan zones; omitted = Automatic routing. */
  scan_zone_id?: string
  /** A scan profile the organization may use. */
  profile_id?: string
}

/** POST /scans/quick: the run started and the (unsaved) scan it belongs to. */
export interface QuickScanResponse {
  scan_run_id: string
  scan_id: string
  /** Always empty: quick scans no longer create an asset group. */
  asset_group_id?: string
  status: string
  target_count: number
}

// ============================================
// FILTER TYPES
// ============================================

export interface ScanWorkflowListFilters {
  /** "readiness" adds each workflow's readiness for this organization. */
  include?: string
  search?: string
  is_active?: boolean
  /** Also list retired system workflows (hidden by default). */
  include_retired?: boolean
  tags?: string
  page?: number
  per_page?: number
}

export interface ScanRunListFilters {
  scan_workflow_id?: string
  asset_id?: string
  /** The scan the runs belong to (a scan's "View all runs"). */
  scan_id?: string
  /** A sensor that took a task of the run (a sensor's "Runs"). */
  sensor_id?: string
  /** Run kinds, comma-separated; system runs are hidden unless named. */
  kind?: string
  /** `system` lists only runs of platform-managed scans (continuous coverage), `user` leaves them out. */
  origin?: 'user' | 'system'
  /** One status, or failed and timed out together. */
  status?: ScanRunStatus | 'failed,timeout'
  trigger_type?: ScanWorkflowTriggerType
  /** One sort key, `-` for descending (created_at, started_at, completed_at, total_findings). */
  sort?: string
  page?: number
  per_page?: number
}

// ============================================
// RESPONSE TYPES
// ============================================

export interface ScanWorkflowListResponse {
  data: ScanWorkflow[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface ScanRunListResponse {
  data: ScanRun[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

// ============================================
// SCAN MANAGEMENT OVERVIEW STATS
// ============================================

export interface StatusCounts {
  total: number
  running: number
  pending: number
  completed: number
  /** Runs that kept results but lost some work (RFC-046 D5). */
  partial?: number
  failed: number
  canceled: number
}

export interface ScanManagementOverview {
  scan_runs: StatusCounts
  scans: StatusCounts
  jobs: StatusCounts
}

// ============================================
// CONTRACT GUARD
// ============================================

/**
 * The run types above are hand-written for their narrower unions; every field
 * they name must be one the API sends. A field the server renamed or never
 * had (a run read as `step_runs` while the API sends `scan_run_steps` left the
 * run map empty) fails the type check here instead of rendering nothing.
 */
type OnlyApiFields<Local, Api> =
  Exclude<keyof Local, keyof Api> extends never
    ? true
    : { notSentByTheApi: Exclude<keyof Local, keyof Api> }
type AssertTrue<T extends true> = T
export type ScanRunFieldsAreApiFields = AssertTrue<
  OnlyApiFields<ScanRun, Schemas['internal_infra_http_handler.RunResponse']>
>
export type StepRunFieldsAreApiFields = AssertTrue<
  OnlyApiFields<StepRun, Schemas['internal_infra_http_handler.StepRunResponse']>
>
