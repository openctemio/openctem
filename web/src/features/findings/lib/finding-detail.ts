/**
 * GET /api/v1/findings/{id} → the `FindingDetail` the detail page and the
 * findings drawer render. One mapping for both, so the two views cannot show
 * different facts about the same finding.
 */

import type {
  ApiDataFlow,
  ApiDataFlowLocation,
  ApiFinding,
  ApiFindingRun,
  ApiFindingFixPlan,
  ApiFindingFixPlanItem,
  ApiFindingSourceData,
} from '../api/finding-api.types'
import type {
  Activity,
  AffectedAsset,
  AssetType,
  ComplianceFramework,
  ComplianceResult,
  DataFlow,
  DataFlowLocation,
  DataFlowLocationType,
  FindingDetail,
  FindingProvenance,
  FindingRunSighting,
  FindingFixPlan,
  FindingFixPlanItem,
  FindingSourceData,
  FindingStatus,
  FindingType,
  PriorityClass,
  SecretType,
} from '../types'
import type { Severity } from '@/features/shared/types'
import { ALL_FINDING_STATUSES } from '../types/finding.types'
import { findingAssetType } from './finding-asset-type'
import { normalizeCriticality } from '@/lib/criticality'
import { epssPair, knownCvss, knownEpssPercentile } from '@/lib/scores'
import { findingSourceLabel } from './source-labels'

const NIL_UUID = '00000000-0000-0000-0000-000000000000'

/** Sources whose findings come from people, not scanners. */
export const HUMAN_SOURCES = new Set([
  'pentest',
  'bug_bounty',
  'red_team',
  'audit',
  'incident',
  'manual',
])

/**
 * Sources whose status, severity and assignee another module manages (a
 * campaign or a program). A finding someone added by hand (`manual`) is not
 * one of them: its owner triages it here like any other finding.
 */
export const TRIAGE_MANAGED_SOURCES = new Set(['pentest', 'bug_bounty', 'red_team'])

/**
 * Status, severity and assignee of a finding another module manages (a
 * campaign or a program) are changed there, so the page and the drawer lock
 * them. One rule for both; the API refuses the change for pentest findings.
 */
export function isTriageLocked(source: string | undefined, readOnly = false): boolean {
  return readOnly || (!!source && TRIAGE_MANAGED_SOURCES.has(source))
}

// The API returns only the statuses of the one registry.
const STATUS_MAP: Record<string, FindingStatus> = Object.fromEntries(
  ALL_FINDING_STATUSES.map((s) => [s, s])
)

function mapAssets(api: ApiFinding): AffectedAsset[] {
  const assets: AffectedAsset[] = []
  const hasAsset = !!api.asset_id && api.asset_id !== NIL_UUID
  if (hasAsset) {
    const crit = api.asset?.criticality
    assets.push({
      id: api.asset_id,
      type: findingAssetType(api),
      name: api.asset?.name || api.asset_id,
      url: api.asset?.web_url,
      criticality: normalizeCriticality(crit),
      exposure: api.asset?.exposure,
      isInternetAccessible: api.asset?.is_internet_accessible,
      isCrownJewel: api.asset?.is_crown_jewel,
    })
  }
  // Pentest-style findings list free-text targets next to (or instead of) an
  // inventory asset.
  const targets = api.metadata?.affected_assets
  if (HUMAN_SOURCES.has(api.source) && Array.isArray(targets)) {
    for (const t of targets as string[]) {
      if (!assets.some((a) => a.name === t)) {
        assets.push({ id: t, type: 'target' as AssetType, name: t })
      }
    }
  }
  return assets
}

function mapActivities(api: ApiFinding): Activity[] {
  // Synthetic entries for the feed. "Recorded" uses created_at (ingest time);
  // first_detected_at is shown separately as "First seen".
  const activities: Activity[] = [
    {
      id: `act-created-${api.id}`,
      type: 'created',
      actor: 'system',
      content: `Recorded by ${api.tool_name}`,
      metadata: { source: api.source, scanId: api.scan_id },
      createdAt: api.created_at,
    },
  ]
  return activities
}

function mapDataFlowLocation(
  loc: ApiDataFlowLocation | undefined,
  type: DataFlowLocationType,
  index: number,
  label?: string
): DataFlowLocation {
  return {
    path: loc?.path,
    line: loc?.line,
    endLine: loc?.end_line,
    column: loc?.column,
    endColumn: loc?.end_column,
    content: loc?.snippet,
    contextSnippet: loc?.context_snippet,
    contextStartLine: loc?.context_start_line,
    label: label || loc?.label,
    index,
    type,
    functionName: loc?.function_name || loc?.fully_qualified_name,
    className: loc?.class_name,
  }
}

/**
 * The primary trace in step order: the first trace's steps when the API
 * sends them, else the grouped locations ordered by their step index.
 */
export function mapDataFlow(df: ApiDataFlow | undefined): DataFlow | undefined {
  if (!df) return undefined
  const trace = df.traces?.find((tr) => (tr.steps?.length ?? 0) > 0)
  let steps: DataFlowLocation[]
  if (trace) {
    steps = [...trace.steps]
      .sort((a, b) => a.index - b.index)
      .map((st, i) => mapDataFlowLocation(st.location, st.location_type, i, st.label))
  } else {
    const grouped: Array<[ApiDataFlowLocation[] | undefined, DataFlowLocationType]> = [
      [df.sources, 'source'],
      [df.intermediates, 'intermediate'],
      [df.sanitizers, 'sanitizer'],
      [df.sinks, 'sink'],
    ]
    steps = grouped
      .flatMap(([locs, type]) => (locs ?? []).map((loc) => ({ loc, type })))
      .sort((a, b) => (a.loc.index ?? 0) - (b.loc.index ?? 0))
      .map(({ loc, type }, i) => mapDataFlowLocation(loc, type, i))
  }
  return steps.length > 0 ? { steps, commitSha: trace?.commit_sha || undefined } : undefined
}

function mapRun(r: ApiFindingRun): FindingRunSighting {
  return {
    id: r.id,
    provider: r.provider,
    externalRunId: r.external_run_id,
    pipelineUrl: r.pipeline_url,
    branch: r.branch,
    commitSha: r.commit_sha,
    pullRequest: r.pull_request,
    isDefaultBranch: r.is_default_branch,
    createdAt: r.created_at,
  }
}

function mapProvenance(api: ApiFinding): FindingProvenance | undefined {
  const p = api.provenance
  if (!p && !api.first_detected_branch && !api.last_seen_branch) return undefined
  return {
    firstDetectedBranch: api.first_detected_branch,
    firstDetectedCommit: api.first_detected_commit,
    lastSeenBranch: api.last_seen_branch,
    lastSeenCommit: api.last_seen_commit,
    lastSeenTool: api.last_seen_tool,
    staleAfterDays: p?.stale_after_days,
    branches: (p?.branches ?? []).map((b) => ({
      name: b.name,
      isDefault: b.is_default,
      isProtected: b.is_protected,
      status: b.status,
      state: b.state,
      resolvedAt: b.resolved_at,
      firstSeenAt: b.first_seen_at,
      lastSeenAt: b.last_seen_at,
      firstCommit: b.first_commit,
      lastCommit: b.last_commit,
    })),
    runs: (p?.runs ?? []).map(mapRun),
    firstRun: p?.first_run ? mapRun(p.first_run) : undefined,
  }
}

function mapFixPlanItems(items: ApiFindingFixPlanItem[] | undefined): FindingFixPlanItem[] {
  return (items ?? []).map((i) => ({
    id: i.id,
    title: i.title,
    severity: i.severity,
    cveId: i.cve_id,
  }))
}

function mapFixPlan(p: ApiFindingFixPlan): FindingFixPlan {
  return {
    targetVersion: p.target_version,
    majorUpgrade: p.major_upgrade,
    openFindings: p.open_findings,
    resolvesCount: p.resolves_count,
    truncated: p.truncated,
    resolves: mapFixPlanItems(p.resolves),
    remaining: mapFixPlanItems(p.remaining),
    completeVersion: p.complete_version,
    completeMajor: p.complete_major,
    completeResolves: p.complete_resolves,
  }
}

export function toFindingDetail(api: ApiFinding): FindingDetail {
  const v = api.vulnerability
  const epss = epssPair(
    { score: api.epss_score, percentile: api.epss_percentile },
    v ? { score: v.epss_score, percentile: v.epss_percentile } : undefined
  )
  const c = api.component
  const meta = api.metadata

  return {
    id: api.id,
    title: api.title || api.rule_name || api.message || v?.title || 'Untitled finding',
    message: api.message,
    description: api.description || api.message,
    severity: api.severity as Severity,
    status: STATUS_MAP[api.status] || 'new',

    cvss: knownCvss(api.cvss_score ?? v?.cvss_score ?? (meta?.cvss as number)),
    // The score reported for this finding itself, without the fallback to
    // its CVE's score (the severity control shows only this one).
    cvssOwn: knownCvss(api.cvss_score ?? (meta?.cvss as number)),
    cvssVector: api.cvss_vector || v?.cvss_vector || (meta?.cvss_vector as string) || undefined,
    cve: api.cve_id || v?.cve_id || (meta?.cve as string) || undefined,
    cwe: api.cwe_ids?.[0] || (meta?.cwe as string) || undefined,
    owasp: api.owasp_ids?.[0] || (meta?.owasp as string) || undefined,
    tags: api.tags || (meta?.tags as string[]) || [],

    filePath: api.file_path,
    startLine: api.start_line,
    endLine: api.end_line,
    startColumn: api.start_column,
    endColumn: api.end_column,

    repositoryUrl: api.asset?.web_url,
    branch: api.last_seen_branch || api.first_detected_branch,
    commitSha: api.last_seen_commit || api.first_detected_commit,

    ruleId: api.rule_id,
    ruleName: api.rule_name,
    toolName: api.tool_name,
    toolVersion: api.tool_version,

    snippet: api.snippet,
    contextSnippet: api.context_snippet,
    contextStartLine: api.context_start_line,

    assets: mapAssets(api),
    evidence: [],

    remediation: {
      description: (meta?.remediation_guidance as string) || api.recommendation || '',
      steps: [],
      references: (meta?.references as string[]) || [],
      progress: api.status === 'resolved' ? 100 : 0,
    },

    source: api.source as FindingDetail['source'],
    scanner: api.tool_name,
    scanId: api.scan_id,
    duplicateOf: api.duplicate_of || undefined,
    relatedFindings: [],

    assignee: api.assigned_to
      ? {
          id: api.assigned_to,
          // Never the raw id as a name: an empty name reads "Assigned" in the UI.
          name: api.assigned_to_user?.name || '',
          email: api.assigned_to_user?.email || '',
          role: 'analyst' as const,
        }
      : undefined,

    discoveredAt: api.first_detected_at || api.created_at,
    resolvedAt: api.resolved_at,
    resolvedBy: api.resolved_by || undefined,
    reviewer: api.reviewer,
    triage: api.triaged_by && {
      ...api.triaged_by,
      at: api.triaged_at,
      decision: api.triage_decision,
      via: api.triage_via,
    },
    steps: {
      fix_reported: api.fix_reported,
      retest: api.retest,
      approval: api.approval,
      closed: api.closed,
    },
    acceptanceExpiresAt: api.acceptance_expires_at,
    closureReason: api.closure_reason,
    closeNote: api.resolution || undefined,
    subStatusId: api.sub_status_id,
    maxAcceptanceDays: api.max_acceptance_days,
    verification: api.verification,
    observation: api.observation,
    validation: api.validation,
    verifiedAt: api.verified_at,
    createdAt: api.created_at,
    updatedAt: api.updated_at,
    rowVersion: api.row_version,
    activities: mapActivities(api),
    commentsCount: api.comments_count,

    isTriaged: api.is_triaged,
    confidence: api.confidence,
    impact: api.impact,
    likelihood: api.likelihood,
    rank: api.rank,
    turn: api.turn,
    slaStatus: api.sla_status,
    slaDeadline: api.sla_deadline,
    slaKevCapped: api.sla_kev_capped,
    slaBasis: api.sla_basis,

    // The finding's own copy first (classifier input), then the CVE record.
    epssScore: epss.score,
    epssPercentile: epss.percentile,
    isInKev: api.is_in_kev || !!v?.cisa_kev,
    branchOnly: api.branch_only || false,
    assetOutOfScope: api.asset_out_of_scope || false,
    seenAgainCount: api.seen_again_count,
    verificationState: api.verification_state,
    holdReasons: api.hold_reasons,
    approvalShort: api.approval_short && {
      ruleName: api.approval_short.rule_name,
      has: api.approval_short.has,
      needs: api.approval_short.needs,
    },
    assetOutOfScopeKind: api.asset?.out_of_scope_kind,
    kevDueDate: api.kev_due_date || v?.cisa_kev?.due_date,
    kevRansomware: api.kev_ransomware,
    exploitFeed: api.exploit_feed
      ? {
          exploitation: api.exploit_feed,
          source: api.exploit_feed_source || '',
          at: api.exploit_feed_at || undefined,
        }
      : undefined,

    priorityClass: api.priority_class as PriorityClass | undefined,
    priorityClassReason: api.priority_class_reason,
    priorityClassOverride: api.priority_class_override,
    sourceSeverity: api.source_severity,
    severityOverride: api.severity_override,
    pendingSeverityRequest: api.pending_severity_request,
    isReachable: api.is_reachable,
    reachableFromCount: api.reachable_from_count,
    isInternetAccessible: api.is_internet_accessible,

    exposureVector: api.exposure_vector,
    isNetworkAccessible: api.is_network_accessible,
    attackPrerequisites: api.attack_prerequisites,
    dataExposureRisk: api.data_exposure_risk,
    reputationalImpact: api.reputational_impact,
    complianceImpact: api.compliance_impact,

    vulnerabilityClass: api.vulnerability_class,
    baselineState: api.baseline_state,
    kind: api.kind,

    remediationType: api.remediation_type,
    estimatedFixTime: api.estimated_fix_time,
    fixComplexity: api.fix_complexity,
    remedyAvailable: api.remedy_available,
    fixCode: api.fix_code,
    fixRegex: api.fix_regex,
    apiRemediation: api.remediation,

    workItemUris: api.work_item_uris,
    occurrenceCount: api.occurrence_count,
    decisionSeenCount: api.decision_seen_count,
    decisionLastSeenAt: api.decision_last_seen_at,
    duplicateCount: api.duplicate_count,
    duplicatesMarked: api.duplicates_marked,
    lastSeenAt: api.last_seen_at,
    lastChange: api.last_change,
    correlationId: api.correlation_id,

    stacks: api.stacks,
    relatedLocations: api.related_locations,
    attachments: api.attachments,

    dataFlow: mapDataFlow(api.data_flow),

    findingType: api.finding_type as FindingType | undefined,

    component: c
      ? {
          packageId: c.package_id || undefined,
          name: c.name,
          version: c.version,
          ecosystem: c.ecosystem,
          purl: c.purl,
          license: c.license,
          fixedIn: c.fixed_in,
          fixedInMajor: c.fixed_in_major,
          fixedVersions: c.fixed_versions,
          dependencyType: c.dependency_type,
          manifestFile: c.manifest_file,
          manifestLine: c.manifest_line,
          dependencyPath: c.dependency_path,
        }
      : undefined,
    provenance: mapProvenance(api),
    packageFix: api.package_fix ? mapFixPlan(api.package_fix) : undefined,
    intel: api.intel
      ? {
          cvssSource: api.intel.cvss_source,
          publishedAt: api.intel.published_at,
          modifiedAt: api.intel.modified_at,
          references: api.intel.references ?? [],
          epssDate: api.intel.epss_date,
          kevDateAdded: api.intel.kev_date_added,
          kevRansomware: api.intel.kev_ransomware,
        }
      : undefined,
    advisory: v
      ? {
          cveId: v.cve_id,
          title: v.title,
          description: v.description,
          cvss: knownCvss(v.cvss_score),
          cvssVector: v.cvss_vector,
          epssScore: v.epss_score,
          epssPercentile: knownEpssPercentile(v.epss_percentile, v.epss_score),
          exploitAvailable: v.exploit_available,
          exploitMaturity: v.exploit_maturity,
          kev: v.cisa_kev
            ? {
                dateAdded: v.cisa_kev.date_added,
                dueDate: v.cisa_kev.due_date,
                ransomwareUse: v.cisa_kev.ransomware_use,
                isPastDue: v.cisa_kev.is_past_due,
              }
            : undefined,
          fixedVersions: v.fixed_versions ?? [],
          references: v.references ?? [],
          publishedAt: v.published_at,
        }
      : undefined,

    secretFacts: api.secret_facts
      ? {
          length: api.secret_facts.length,
          shortLength: api.secret_facts.short_length,
          keyLines: api.secret_facts.key_lines,
          passphrase: api.secret_facts.passphrase,
          placeholder: api.secret_facts.placeholder,
          lines: api.secret_facts.lines,
          linesCommit: api.secret_facts.lines_commit,
        }
      : undefined,
    secretDetails: api.secret_type
      ? {
          secretType: api.secret_type as SecretType,
          service: api.secret_service,
          valid: api.secret_valid,
          revoked: api.secret_revoked,
          maskedValue: api.secret_masked_value,
          entropy: api.secret_entropy,
          scopes: api.secret_scopes,
          expiresAt: api.secret_expires_at,
          rotationDueAt: api.secret_rotation_due_at,
          ageInDays: api.secret_age_in_days,
          commitCount: api.secret_commit_count,
          inHistoryOnly: api.secret_in_history_only,
          verifiedAt: api.secret_verified_at,
        }
      : undefined,
    complianceDetails: api.compliance_framework
      ? {
          framework: api.compliance_framework as ComplianceFramework,
          frameworkVersion: api.compliance_framework_version,
          controlId: api.compliance_control_id,
          controlName: api.compliance_control_name,
          controlDescription: api.compliance_control_description,
          result: api.compliance_result as ComplianceResult | undefined,
          section: api.compliance_section,
        }
      : undefined,
    web3Details: api.web3_chain
      ? {
          chain: api.web3_chain,
          chainId: api.web3_chain_id,
          contractAddress: api.web3_contract_address,
          swcId: api.web3_swc_id,
          functionSignature: api.web3_function_signature,
          txHash: api.web3_tx_hash,
          functionSelector: api.web3_function_selector,
          bytecodeOffset: api.web3_bytecode_offset,
        }
      : undefined,
    misconfigDetails: api.misconfig_policy_id
      ? {
          policyId: api.misconfig_policy_id,
          policyName: api.misconfig_policy_name,
          resourceType: api.misconfig_resource_type,
          resourceName: api.misconfig_resource_name,
          resourcePath: api.misconfig_resource_path,
          expected: api.misconfig_expected,
          actual: api.misconfig_actual,
          cause: api.misconfig_cause,
        }
      : undefined,

    scannerFacts: {
      family: api.family || undefined,
      vprScore: api.vpr_score ?? undefined,
      cvssVersion: api.cvss_version || undefined,
      cvssV2Vector: api.cvss_v2_vector || undefined,
      cvssV3Vector: api.cvss_v3_vector || undefined,
      cveIds: api.cve_ids ?? [],
      patchPublishedAt: api.patch_published_at || undefined,
      exploitAvailable: api.exploit_available || undefined,
      networkPort: api.network_port || undefined,
      networkTransport: api.network_transport || undefined,
      networkService: api.network_service || undefined,
    },
    sourceData: mapFindingSourceData(api.source_data),
    locations: api.locations?.length
      ? api.locations.map((l) => ({
          assetId: l.asset_id,
          assetName: l.asset_name,
          label: l.label,
          state: l.state,
          stateAt: l.state_at,
          version: l.version || undefined,
          lastSeenAt: l.last_seen_at,
        }))
      : undefined,
    scannerOutput: api.scanner_output?.text
      ? {
          text: api.scanner_output.text,
          updatedAt: api.scanner_output.updated_at,
          truncated: api.scanner_output.truncated,
        }
      : undefined,

    metadata: meta,
  }
}

/**
 * The short name of a finding for breadcrumbs and tab titles: the CVE when
 * there is one, with its package in brackets ("CVE-2024-21538 (cross-spawn)"),
 * else the title. Brackets, not a separator glyph: the same text is the
 * browser tab's title, and it reads the same in every language.
 */
export function findingShortName(f: Pick<FindingDetail, 'cve' | 'title' | 'component'>): string {
  if (f.cve && f.component?.name) return `${f.cve} (${f.component.name})`
  if (f.cve) return f.cve
  return f.title
}

export { findingSourceLabel, isKnownFindingSource } from './source-labels'

type Translate = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** findingSourceLabel, translated. */
export function findingSourceText(t: Translate, source: string | undefined): string {
  return t(`findings.source.${source || 'unknown'}`, findingSourceLabel(source))
}

const TYPE_LABELS: Record<string, string> = {
  vulnerability: 'Vulnerability',
  compliance: 'Configuration check',
  misconfiguration: 'Misconfiguration',
  secret: 'Leaked secret',
  license: 'License issue',
  web3: 'Smart contract issue',
}

/**
 * What kind of problem the finding is, in words a reader tells apart at a
 * glance: a configuration check that failed is not a vulnerability, whatever
 * tool reported it (the source says that, separately).
 */
export function findingTypeText(t: Translate, type: string | undefined): string {
  const key = type || 'vulnerability'
  return t(`findings.kind.${key}`, TYPE_LABELS[key] ?? key)
}

function same(a?: string, b?: string) {
  return (a ?? '').trim().toLowerCase() === (b ?? '').trim().toLowerCase()
}

/**
 * The description worth reading. Scanners often send the title again as the
 * "description" (the title falls back to the message); the CVE record
 * usually has the real text. `fromAdvisory`
 * says the text came from the CVE record.
 */
export function findingDescription(
  f: Pick<FindingDetail, 'description' | 'title' | 'message' | 'advisory'>
): { text: string; fromAdvisory: boolean } {
  const own = (f.description ?? '').trim()
  const advisory = (f.advisory?.description ?? '').trim()
  const ownIsTitle = !own || same(own, f.title)
  if (ownIsTitle && advisory) return { text: advisory, fromAdvisory: true }
  return { text: ownIsTitle ? '' : own, fromAdvisory: false }
}

/**
 * Maps the detail's source_data (CTIS 1.4) to the view model. Undefined when
 * the source sent nothing beyond the normalized finding. Values stay strings
 * the view renders as text; source fields are sorted by key for a stable
 * order.
 */
export function mapFindingSourceData(
  api: ApiFindingSourceData | undefined
): FindingSourceData | undefined {
  if (!api) return undefined
  const n = api.native
  const l = api.lifecycle
  const s = api.solution
  const data: FindingSourceData = {
    native: n
      ? {
          scheme: n.scheme,
          vulnId: n.vuln_id,
          instanceId: n.instance_id,
          family: n.family,
          severity: n.severity,
          status: n.status,
          detectionType: n.detection_type,
          credentialed: n.credentialed,
          rawRef: n.raw_ref,
        }
      : undefined,
    scores: (api.scores ?? []).map((x) => ({
      system: x.system,
      version: x.version,
      vector: x.vector,
      value: x.value,
      label: x.label,
      source: x.source,
      asOf: x.as_of,
    })),
    vulnerabilityIds: api.vulnerability_ids ?? [],
    lifecycle: l
      ? {
          firstFound: l.first_found,
          lastFound: l.last_found,
          lastFixed: l.last_fixed,
          timesFound: l.times_found,
          state: l.state,
        }
      : undefined,
    solution: s
      ? { type: s.type, patchPublishedAt: s.patch_published_at, advisories: s.advisories ?? [] }
      : undefined,
    vex: api.vex
      ? {
          status: api.vex.status,
          justification: api.vex.justification,
          statement: api.vex.statement,
          source: api.vex.source,
          asOf: api.vex.as_of,
        }
      : undefined,
    sourceExtra: Object.entries(api.source_extra ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    rule:
      api.rule && (api.rule.path || api.rule.pack || api.rule.source === 'tenant')
        ? api.rule
        : undefined,
    locationKey: api.location_key || undefined,
  }
  const empty =
    !data.native &&
    data.scores.length === 0 &&
    data.vulnerabilityIds.length === 0 &&
    !data.lifecycle &&
    !data.solution &&
    !data.vex &&
    data.sourceExtra.length === 0 &&
    !data.rule &&
    !data.locationKey
  return empty ? undefined : data
}
