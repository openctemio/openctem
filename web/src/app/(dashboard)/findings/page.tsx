'use client'

import {
  decodeDensity,
  encodeDensity,
  type DataTableBulk,
  type DataTableSelection,
  type TableDensity,
} from '@/features/shared/components/data-table'
import {
  BULK_BY_FILTER_MAX,
  operationAsBulkResult,
  runFindingsBulkByFilter,
  selectionFilter,
  summarizeStopped,
} from '@/features/findings/lib/bulk-by-filter'
import { BulkChangePreview } from '@/features/findings/components/bulk-change-preview'
import {
  BulkDismissDialog,
  type SuggestedRule,
} from '@/features/findings/components/bulk-dismiss-dialog'
import { announceDismissResult } from '@/features/findings/components/bulk-dismiss-result'
import { FindingSelfApproveDialog } from '@/features/findings/components/finding-self-approve-dialog'
import { approvalBatchApi, type ApprovalBatch } from '@/features/findings/api/use-approval-batches'
import type { DismissSelection } from '@/features/findings/lib/bulk-dismiss'
import { StartCheckDialog, type CheckSelection } from '@/features/ai-checks'
import { useAIUsable } from '@/features/ai-checks/api/use-ai-usable'
import { SuppressionFormDialog } from '@/features/exceptions/components/suppression-form-dialog'
import { buildFindingsQuery } from '@/features/findings/api/findings-query'
import {
  evaluateFindingTransitions,
  type EvaluatedTransition,
} from '@/features/findings/api/use-finding-transitions'
import { summarizeDryRun } from '@/features/findings/lib/transition-reasons'
import { FindingSubStatus } from '@/features/findings/components/lifecycle/finding-sub-status'
import { useListParams } from '@/hooks/use-list-params'
import {
  summarizeBulkResult,
  type BulkFindingResult,
  type BulkSummary,
} from '@/features/findings/lib/bulk-result'
import { formatCalendarDate } from '@/lib/format-metric'
import { useState, useMemo, useCallback, useEffect, useRef } from 'react'
import {
  DEFAULT_FINDING_LENS,
  lensLabelKey,
  parseFindingLens,
} from '@/features/findings/lib/state-lens'
import {
  DEFAULT_PRACTICE_VIEW,
  PRACTICE_PARAM,
  parsePracticeView,
  practiceViewParams,
  type PracticeView,
} from '@/features/findings/lib/practice'
import { FindingsBaseChips } from '@/features/findings/components/base-chips'
import { AddFilterPopover } from '@/features/findings/filters/add-filter-popover'
import { ComplianceBenchmarksPanel } from '@/features/findings/components/compliance-benchmarks-panel'
import { usePracticeCounts } from '@/features/findings/api/use-practice-counts'
import { findingSourceText, mapDataFlow } from '@/features/findings/lib/finding-detail'
import {
  readFindingHash,
  useDrawerKeyboardNav,
  findingListPosition,
  writeFindingHash,
} from '@/features/findings/hooks/use-drawer-navigation'
import {
  useUrlParams,
  useUrlParam,
  useUrlFilter,
  useUrlFilterList,
  useUrlSettled,
  pushUrlSearch,
  replaceUrlSearch,
} from '@/hooks/use-url-param'
import {
  buildDrillDownSearch,
  buildGroupedSearch,
  drillOrigin,
  drillValue,
  removeFilterParam,
} from '@/features/findings/lib/drilldown'
import {
  useFindingSourcesApi,
  groupFindingSourcesByCategory,
} from '@/features/config/api/finding-source-api'
import { useSearchQuery } from '@/hooks/use-search-query'
import { toDisplayText } from '@/lib/untrusted-text'
import { useOpenForm } from '@/hooks/use-open-form'
import type { ColumnDef, SortingState, VisibilityState } from '@tanstack/react-table'
import {
  DEFAULT_SORTING,
  SORTABLE_COLUMNS,
  parseSortParam,
  sameSorting,
  toApiSort,
} from '@/features/findings/lib/table-sort'
import { Main } from '@/components/layout'
import {
  PageHeader,
  SeverityBadge,
  DataTable,
  DataTableColumnHeader,
  FacetPanel,
  FilterPanelSlot,
  openFilterPanel,
  useFilterPanelOpen,
  FacetSection,
  FacetOption,
  FacetToggle,
  FacetGroupLabel,
  FilterSheet,
  DrillDownBreadcrumb,
  ErrorState,
  type MobileRowSelection,
  PageStack,
  usePhoneSelectMode,
} from '@/features/shared'
import { GatedButton } from '@/features/shared/components/gated-button'
import { useIsMobile } from '@/hooks/use-mobile'
import { cn } from '@/lib/utils'
import { SEVERITY_DOT_COLORS } from '@/lib/severity-colors'
import { SEVERITY_LEVELS, type SeverityLevel } from '@/lib/severity'
import { useSeverityLabel } from '@/hooks/use-scale-labels'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { DecorativeText } from '@/components/ui/decorative-text'
import { Tag } from '@/components/ui/tag'
import { ToolbarSelect } from '@/features/shared/components/toolbar-select'
import {
  ListCount,
  ListTitleRow,
  ListViewChanged,
} from '@/features/shared/components/list-title-row'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { accessStateOf, errorDetails } from '@/lib/api/access-state'
import { describePermissionDenied } from '@/lib/api/permission-denied'
import {
  useFindingQuickViews,
  refreshFindingQuickViews,
} from '@/features/findings/api/use-quick-views'
import {
  QUICK_VIEW_LABELS,
  INFORMATIONAL_ONLY,
  INFORMATIONAL_PARAM,
  defaultHidesInformational,
  informationalHidden,
  knownQuickViews,
  quickViewHref,
  quickViewIsActive,
  quickViewIsDanger,
  withInformational,
  quickViewLabelKey,
  type QuickViewKey,
} from '@/features/findings/lib/quick-views'
import { findingsCountLabel } from '@/features/findings/lib/count-label'
import { InformationalChip } from '@/features/findings/components/informational-chip'
import {
  startSession as startTriageSession,
  triageHref,
} from '@/features/findings/lib/triage-session'
import { useRouter } from 'next/navigation'
import { shareableLink } from '@/lib/org-link'
import {
  FilterBar,
  InvalidFilterNotice,
  invalidFilterParams,
} from '@/features/findings/filters/filter-bar'
import {
  CONTEXT_FILTER_PARAMS,
  FILTER_BAR_SKIP_PARAMS,
  OWNED_FILTER_PARAMS,
  useFindingFilterContract,
  withOwnedFields,
} from '@/features/findings/filters/contract'
import { NON_FILTER_PARAMS, readFilters } from '@/features/findings/filters/model'
import { reachableRows } from '@/lib/list-reach'
import { applyTextFilter, filterParams } from '@/features/findings/filters/filter-query-mode'
import {
  FROM_VIEW_PARAM,
  modePageParams,
  queryModeIn,
  useListQueryMode,
  viewOpensInQueryMode,
  withQueryMode,
} from '@/features/query/components/query-mode'
import { useSavedViews } from '@/features/saved-views/api/use-saved-views'
import {
  FINDINGS_DROP_ORDER,
  columnsToSave,
  defaultColumns,
  parseColumnsParam,
  readSavedColumns,
  sameColumns,
  serializeColumns,
  titleTarget,
  visibilityOf,
  visibleFrom,
} from '@/features/findings/lib/list-columns'
import { viewChanges } from '@/features/saved-views/lib/view-changes'
import {
  viewFields,
  viewFilters,
  withFilter,
  type FieldContract,
} from '@/features/findings/filters/model'
import { findingsEmptyKind, practiceKnownToHoldFindings } from '@/features/findings/lib/empty-kind'
import {
  FINDINGS_EXPORT_COLUMN_LABELS,
  downloadFindingsExport,
  exportTruncated,
} from '@/features/findings/api/export-findings'
import { HeldForCheckCount } from '@/features/findings/components/held-for-check-count'
import { FindingsEmptyState } from '@/features/findings/components/findings-empty-state'
import {
  Download,
  RefreshCw,
  MoreHorizontal,
  UserPlus,
  Flag,
  CircleSlash,
  Plus,
  ListChecks,
  FileUp,
  Loader2,
  Route,
  ClipboardList,
  Sparkles, // decoration-ok: the AI icon
  Wrench,
  ArrowLeft,
  Layers,
  SquareCode,
} from 'lucide-react'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import {
  FindingStatusBadge,
  FindingDetailDrawer,
  CreateFindingDialog,
  FINDING_STATUS_CONFIG,
  findingStatusesInCategory,
} from '@/features/findings'
import { ExploitSignals } from '@/features/findings/components/exploit-signals'
import { listQuery, writeListContext } from '@/features/findings/lib/list-context'
import { FindingAssetCell } from '@/features/findings/components/cells/finding-asset-cell'
import { DuplicatesChip } from '@/features/findings/components/cells/duplicates-chip'
import { NotSeenChip } from '@/features/findings/components/cells/not-seen-chip'
import { notSeenSince } from '@/features/findings/lib/not-seen'
import { FindingTitleCell } from '@/features/findings/components/cells/finding-title-cell'
import { FindingWhyCell } from '@/features/findings/components/cells/finding-why-cell'
import { FindingRowId } from '@/features/findings/components/cells/finding-row-id'
import { findingRowTone } from '@/features/findings/lib/row-tone'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import { BranchOnlyBadge } from '@/features/findings/components/branch-only-badge'
import { OutOfScopeBadge } from '@/features/shared/components/out-of-scope-badge'
import { OutOfScopeChip } from '@/features/shared/components/out-of-scope-chip'
import { ScopeChangeChip } from '@/features/scope/components/scope-change-chip'
import { outOfScopeView, withOutOfScope } from '@/features/shared/lib/out-of-scope'
import {
  useCappedFindingsCount,
  useOutOfScopeFindings,
} from '@/features/findings/api/use-findings-count'
import { SLA_STATUS_LABELS, type SLAStatus } from '@/features/repositories/types/repository.types'
import { SlaDueChip } from '@/features/sla/components/sla-due-chip'
import {
  FindingRowMenu,
  type FindingRowAction,
} from '@/features/findings/components/finding-row-menu'
import { FindingPhoneCard } from '@/features/findings/components/finding-phone-card'
import { FindingTurnPerson } from '@/features/findings/components/finding-turn'
import { FindingLastChange } from '@/features/findings/components/finding-last-change'
import { AssigneeFacet } from '@/features/findings/components/assignee-facet'
import { FINDING_TURNS, isFindingTurn } from '@/features/findings/lib/finding-turn'
import { AssigneeSelect, type AssigneeUser } from '@/features/findings/components/assignee-select'
import {
  FindingGroupsTable,
  GROUP_BY_DIMENSIONS,
  groupDisplayLabel,
} from '@/features/findings/components/finding-groups-table'
import { AutoAssignDialog } from '@/features/findings/components/auto-assign-dialog'
import type { GroupByDimension } from '@/features/findings/api/use-finding-groups'
import {
  FindingContextChips,
  hasFindingContextFilters,
} from '@/features/findings/components/finding-context-chips'
import { MarkFixedDialog } from '@/features/findings/components/mark-fixed-dialog'
import { CreateTicketDialog } from '@/features/findings/components/create-ticket-dialog'
import { useCanCreateTicket } from '@/features/findings/hooks/use-can-create-ticket'
import { AddFindingsToTaskDialog } from '@/features/remediation-hub/components/add-findings-to-task-dialog'
import { CreateTaskFromQueryDialog } from '@/features/remediation-hub/components/create-task-from-query-dialog'
import { taskQueryApi } from '@/features/remediation-hub/api/use-task-query'
import { VerifyGroupActions } from '@/features/findings/components/verify-group-actions'
import { VerifyNoCveList } from '@/features/findings/components/verify-no-cve-list'
import {
  queueContextFilters,
  verifyQueueQuery,
  verifyQueueNoCveQuery,
} from '@/features/findings/lib/verify-queue'
import { type FindingGroup } from '@/features/findings/api/use-finding-groups'
import {
  useFindingsApi,
  buildFindingsEndpoint,
  useFindingApi,
  useFindingStatsApi,
  buildFindingsExportUrl,
  type FindingStatsFilters,
} from '@/features/findings/api/use-findings-api'
import { advancedFindingsDocument } from '@/features/findings/api/advanced-fetch'
import { ConfirmDialog, ConfirmSample } from '@/components/confirm-dialog'
import { confirmName } from '@/lib/confirm-name'
import type { ApiFinding, FindingApiFilters } from '@/features/findings/api/finding-api.types'
import type { Finding, FindingStatus } from '@/features/findings'
import type { Severity } from '@/features/shared/types'
import { toast } from 'sonner'
import { copyToClipboard } from '@/lib/clipboard'
import { getErrorMessage } from '@/lib/api/error-handler'
import { del, post } from '@/lib/api/client'
import { usePermissions } from '@/context/permission-provider'
import { ImportResultsDialog } from '@/features/findings/components/import-results-dialog'
import { Permission } from '@/lib/permissions'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { findingAssetType } from '@/features/findings/lib/finding-asset-type'
import { maskedFindingLocation } from '@/features/findings/lib/finding-location'
import { hasSecretMask, maskSensitiveText } from '@/lib/mask-sensitive'
import { displayTitle } from '@/features/findings/lib/finding-display'
import { FINDINGS_LEGACY_URL_ALIASES, migrateLegacyParams } from '@/lib/filters/url-codec'
import {
  SavedViewsMenu,
  summarizeChanges,
  type SavedViewsActions,
} from '@/features/saved-views/components/saved-views-menu'
import { baseViewSearch, deriveBaseView } from '@/features/findings/lib/view-base'
import { savedViewId, type SavedView } from '@/features/saved-views/api/use-saved-views'
import { FINDINGS_LIST_HIDDEN_STATUSES } from '@/features/findings/lib/list-defaults'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { formatNumber } from '@/lib/app-locale'
import { useDataReach } from '@/features/shared/hooks/use-scoped-empty'
import { useBulkAssignableMembers } from '@/features/findings/api/use-bulk-assignable-members'
import { knownCvss, knownEpssPercentile } from '@/lib/scores'

// ============================================
// Transform API Finding to UI Finding
// ============================================

function transformApiToUiFinding(api: ApiFinding): Finding {
  // Build location string — different sources have different location semantics:
  // Scanner findings: file_path[:line] with optional branch prefix
  // Pentest findings: asset name or affected targets (no file_path)
  let locationName = ''
  if (api.file_path) {
    locationName = api.file_path
    if (api.first_detected_branch) {
      locationName = `${api.first_detected_branch}:${locationName}`
    }
    if (api.start_line) {
      locationName = `${locationName}:${api.start_line}`
    }
  } else if (api.asset?.name) {
    locationName = api.asset.name
  } else if (api.metadata?.affected_assets) {
    const targets = api.metadata.affected_assets as string[]
    locationName = targets.length > 0 ? targets[0] : ''
    if (targets.length > 1) locationName += ` +${targets.length - 1}`
  }
  if (!locationName) locationName = api.asset_id || '-'

  // The row's DISPLAY text is masked here, once, where the API row becomes the
  // list row: a title or a location never shows an e-mail address, a URL
  // credential or a secret in clear (the cells mask again; it is idempotent).
  // Ids, the file path, the URL and everything a request or a link is built
  // from stay as the API sent them. "Show" is on the finding page.

  return {
    id: api.id,
    location: maskedFindingLocation(api),
    title: maskSensitiveText(api.title || api.rule_name || api.message),
    message: api.message,
    description: api.description || api.snippet || api.message,
    severity: api.severity as Severity,
    status: api.status as FindingStatus,
    subStatusId: api.sub_status_id,
    cvss: knownCvss(api.cvss_score),
    cvssVector: api.cvss_vector,
    cve: api.cve_id,
    cwe: api.cwe_ids?.[0],
    owasp: api.owasp_ids?.[0],
    tags: api.tags || [],
    assets: [
      {
        id: api.asset_id,
        type: findingAssetType(api),
        name: maskSensitiveText(locationName),
        url: api.location,
      },
    ],
    evidence: api.snippet
      ? [
          {
            id: 'snippet-1',
            type: 'code' as const,
            title: 'Code Snippet',
            content: api.snippet,
            createdAt: api.created_at,
            createdBy: { id: 'system', name: 'System', email: '', role: 'admin' as const },
          },
        ]
      : [],
    remediation: {
      description: api.recommendation || api.resolution || '',
      steps: [],
      references: (api.metadata?.references as string[]) || [],
      progress: api.status === 'resolved' ? 100 : 0,
    },
    // Assignee - only show name/email if enriched data is available
    // If assigned_to_user is not present, name will be empty
    // AssigneeSelect will detect this and fetch user info when needed
    assignee: api.assigned_to
      ? {
          id: api.assigned_to,
          name: api.assigned_to_user?.name || '',
          email: api.assigned_to_user?.email || '',
          role: 'analyst' as const,
        }
      : undefined,
    team: undefined,
    // Location / repo / tool — needed so the detail drawer's "Affected Code"
    // panel and code highlighter render when opened from the list. The drawer
    // reads these typed fields directly; without them they were always blank
    // even though the API returns file_path/start_line/etc. (mirrors the
    // [id] detail-page transform).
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
    contextSnippet: api.context_snippet,
    source: api.source as Finding['source'],
    scanner: api.tool_name,
    scanId: api.scan_id,
    duplicateOf: undefined,
    relatedFindings: [],
    remediationTaskId: undefined,
    // Linked tickets: the row menu does not offer a second one.
    workItemUris: api.work_item_uris,
    discoveredAt: api.first_detected_at || api.created_at,
    resolvedAt: api.resolved_at,
    verifiedAt: undefined,
    createdAt: api.created_at,
    updatedAt: api.updated_at,
    lastChange: api.last_change,
    // SLA tracking
    turn: api.turn,
    reviewer: api.reviewer,
    slaStatus: api.sla_status,
    slaDeadline: api.sla_deadline,
    slaKevCapped: api.sla_kev_capped,
    // Threat Intel Enrichment (RFC-004)
    epssScore: api.epss_score,
    epssPercentile: knownEpssPercentile(api.epss_percentile, api.epss_score),
    isInKev: api.is_in_kev,
    kevDueDate: api.kev_due_date,
    kevRansomware: api.kev_ransomware,
    // Priority Classification (RFC-004)
    priorityClass: api.priority_class,
    priorityClassReason: api.priority_class_reason,
    priorityClassOverride: api.priority_class_override,
    isReachable: api.is_reachable,
    reachableFromCount: api.reachable_from_count,
    // Data Flow (Attack Path / Taint Tracking)
    // Use has_data_flow flag for list view (no full data loaded)
    // When api.data_flow is present (detail view), use full data
    hasDataFlow: api.has_data_flow || false,
    branchOnly: api.branch_only || false,
    observation: api.observation,
    lastSeenAt: api.last_seen_at,
    assetOutOfScope: api.asset_out_of_scope || false,
    assetOutOfScopeKind: api.asset?.out_of_scope_kind,
    dataFlow: mapDataFlow(api.data_flow),
  }
}

// ============================================
// Loading Skeleton
// ============================================

type FacetSeverity = SeverityLevel

/** The "AI took part" filter as the API's contract describes it. */
const VIA_FIELD: FieldContract = { name: 'via', type: 'string', ops: ['eq'] }

const PAGE_SIZES = [10, 20, 30, 50, 100]
// A refused read shows no row, whatever an earlier answer left on screen.
const NO_FINDINGS: Finding[] = []
/** Short option labels — the trigger's layers icon already says "group by". */
const GROUP_BY_LABELS: Record<GroupByDimension, string> = {
  cve_id: 'CVE',
  rule_id: 'Rule',
  asset_id: 'Asset',
  owner_id: 'Owner',
  severity: 'Severity',
  source: 'Source',
  component_id: 'Component',
  finding_type: 'Type',
  family: 'Family',
}
const GROUP_BY_LABEL_KEYS: Record<GroupByDimension, string> = {
  cve_id: 'findings.groupBy.cve_id',
  rule_id: 'findings.groupBy.rule_id',
  asset_id: 'findings.groupBy.asset_id',
  owner_id: 'findings.groupBy.owner_id',
  severity: 'findings.groupBy.severity',
  source: 'findings.groupBy.source',
  component_id: 'findings.groupBy.component_id',
  finding_type: 'findings.groupBy.finding_type',
  family: 'findings.groupBy.family',
}
const FILTERS_OPEN_KEY = 'openctem:findings-filters-open'
// The status filter groups the one registry by category; every status appears
// once. Pentest pre-publication states get their own group (hidden by default).
const PRE_PUBLICATION: readonly string[] = FINDINGS_LIST_HIDDEN_STATUSES
const STATUS_GROUPS = [
  {
    key: 'open',
    label: 'Open',
    values: findingStatusesInCategory('open').filter((s) => !PRE_PUBLICATION.includes(s)),
  },
  { key: 'in_progress', label: 'In progress', values: findingStatusesInCategory('in_progress') },
  { key: 'closed', label: 'Closed', values: findingStatusesInCategory('closed') },
  { key: 'pre_publication', label: 'Pentest workflow', values: [...PRE_PUBLICATION] },
]
const SLA_OPTIONS: SLAStatus[] = ['overdue', 'exceeded', 'warning', 'on_track', 'not_applicable']
const PRIORITY_OPTIONS = [
  { value: 'P0', hint: 'Act now' },
  { value: 'P1', hint: 'High' },
  { value: 'P2', hint: 'Medium' },
  { value: 'P3', hint: 'Low' },
]

/**
 * The placeholder before the page knows its URL: a toolbar row of the real toolbar's height
 * over placeholder rows. The first load of the rows themselves keeps the real
 * toolbar (`DataTable` `isLoading`).
 */
function FindingsTableSkeleton() {
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <Skeleton className="h-control-field min-w-0 flex-1 max-md:h-control-touch" />
        <Skeleton className="h-control-field w-28 shrink-0 max-md:h-control-touch" />
      </div>
      <div className="space-y-2 rounded-md border p-3">
        {Array.from({ length: 8 }).map((_, i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    </div>
  )
}

export default function FindingsPage() {
  return <FindingsContent />
}

function FindingsContent() {
  const router = useRouter()
  const searchParams = useUrlParams()
  // False for the one render a client-side navigation makes before the address
  // bar holds this page's URL: every URL param read then is the previous
  // page's. No request is sent until it is true (see useUrlSettled).
  const urlSettled = useUrlSettled()
  // The page URL uses the API's own filter params (RFC-048), so a page link and
  // the API query are the same words. Old page links are rewritten once below.
  const assetIdFilter = searchParams.get('asset_id')
  // A filter chips cannot show (query text mode); only the list resolves it.
  const fqParam = searchParams.get('fq')
  const scanIdFilter = searchParams.get('scan_id')

  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  // Selected finding IDs, lifted from the DataTable via onSelectionChange. The
  // table owns its checkbox state internally; previously nothing synced it out
  // so selectedCount was always 0 and the bulk-action bar never appeared.
  // The table's selection: checked rows of this page, or every finding the
  // list's filter selects ("Select all N that match", applied by the server).
  const [bulkSelection, setBulkSelection] = useState<DataTableSelection<Finding> | null>(null)
  const selectedFindings = useMemo(
    () => (bulkSelection?.kind === 'ids' ? bulkSelection.rows : []),
    [bulkSelection]
  )
  const selectedFindingIds = useMemo(() => selectedFindings.map((f) => f.id), [selectedFindings])
  const bulkAssignable = useBulkAssignableMembers(selectedFindingIds, selectedFindingIds.length > 0)
  const byFilter = bulkSelection?.kind === 'filter'
  // How many findings a bulk change asks for: the rows, or the filter's total.
  const selectedTotal =
    bulkSelection?.kind === 'filter' ? bulkSelection.total : selectedFindingIds.length
  // Bumped to clear the table's own checkbox state along with ours.
  const [selectionEpoch, setSelectionEpoch] = useState(0)
  const clearSelection = useCallback(() => {
    setBulkSelection(null)
    setSelectionEpoch((e) => e + 1)
  }, [])
  // Filters live in the URL so a view can be linked to. "The criticals from our
  // VA scanner" should be a link someone can paste, not a sequence of clicks to
  // reproduce.
  // Severity / status / priority are multi-select lists (comma-separated). A
  // legacy single value (?severity=critical, ?priority=P0 from dashboard links)
  // parses as a one-item list, so old links keep working; 'all' is ignored.
  const [severityParam, setSeverityParam] = useUrlFilterList('severity')
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)
  const [bulkResolveOpen, setBulkResolveOpen] = useState(false)
  // Bulk Dismiss: the selection it opened with, and the suppression rule it
  // may suggest instead (null: the rule form is closed).
  const [dismissSelection, setDismissSelection] = useState<DismissSelection | null>(null)
  const [dismissOpen, setDismissOpen] = useState(false)
  const [ruleDefaults, setRuleDefaults] = useState<SuggestedRule | null>(null)
  // The group a Dismiss sent to approval that the caller may approve alone.
  const [selfApproveGroup, setSelfApproveGroup] = useState<ApprovalBatch | null>(null)
  const [bulkResolveNote, setBulkResolveNote] = useState('')
  // The dry run the confirm dialog ran for the checked rows (one per status).
  const [bulkPreview, setBulkPreview] = useState<{
    status: string
    results: EvaluatedTransition[]
  } | null>(null)
  // A bulk status move or assignment waits here until the user confirms it.
  const [bulkPending, setBulkPending] = useState<
    | { kind: 'status'; status: 'confirmed' | 'in_progress' }
    | { kind: 'assign'; user: AssigneeUser }
    | null
  >(null)
  const [findingToDelete, setFindingToDelete] = useState<Finding | null>(null)
  const [isDeleting, setIsDeleting] = useState(false)
  const [createDialogOpen, setCreateDialogOpen] = useState(false)
  const [importDialogOpen, setImportDialogOpen] = useState(false)
  const [statusParam, setStatusParam] = useUrlFilterList('status')
  // Multiple sources at once: "everything from code scanning" is one question,
  // and it spans sast and secret. Comma-separated, matching what the API takes.
  const [sourceFilter, setSourceFilter] = useUrlFilterList('source')
  // CTEM signals are independent, stackable filters — each lives in its own URL
  // param so "P0 AND reachable AND KEV" is one link, not three mutually-exclusive
  // choices. The backend FindingFilter ANDs priority_classes + is_in_kev +
  // is_reachable + sla_status, so the UI param model must let them coexist.
  //  - `priority` : the P0–P3 class (single value)
  //  - `kev`      : boolean flag → is_in_kev
  //  - `reachable`: boolean flag → is_reachable
  //  - `sla_status`: multi-select list → sla_status
  const [priorityParam, setPriorityParam] = useUrlFilterList('priority_class')
  const [kevFilter, setKevFilter] = useUrlFilter('is_in_kev', 'false')
  const [reachableFilter, setReachableFilter] = useUrlFilter('is_reachable', 'false')
  // Findings seen only on a feature branch are not exposure: the list leaves
  // them out unless this is on (then it shows only them).
  const [branchOnlyFilter, setBranchOnlyFilter] = useUrlFilter('branch_only', 'false')
  const [slaFilter, setSlaFilter] = useUrlFilterList('sla_status')
  const [turnParam, setTurnParam] = useUrlFilterList('turn')
  const turnFilter = useMemo(() => turnParam.filter(isFindingTurn), [turnParam])
  // Set by the Pending approval and Accepted · expiring quick views.
  const [pendingApprovalParam, setPendingApprovalParam] = useUrlFilter('pending_approval', '')
  const [acceptanceExpiresParam, setAcceptanceExpiresParam] = useUrlFilter(
    'acceptance_expires_at_lte',
    ''
  )
  const pendingApprovalFilter =
    pendingApprovalParam === 'true' ? true : pendingApprovalParam === 'false' ? false : undefined
  const [searchQuery, setSearchQuery] = useUrlFilter('q', '')
  // The state lens (Open, the default · Fixed · Dismissed · All). A saved
  // view carries its own status scope, so the default lens is not laid on top
  // of one; a lens picked explicitly still is.
  const rawLens = useUrlParam('state')
  const [, setLensParam] = useUrlFilter('state', DEFAULT_FINDING_LENS)
  const lens = parseFindingLens(rawLens)
  // The practice switch (Vulnerabilities, the default: every practice but
  // compliance · Compliance · one practice · All). Like the lens, a saved view
  // carries its own scope, so the default is not laid on top of one; a
  // practice picked explicitly still is.
  const rawPractice = useUrlParam(PRACTICE_PARAM)
  const [, setPracticeParam] = useUrlFilter(PRACTICE_PARAM, DEFAULT_PRACTICE_VIEW)
  const practiceView = parsePracticeView(rawPractice)
  // "Assigned to me" / My Work: findings the current user is the assignee of,
  // owns the asset of, or is a member of an assigned group. Independent, stackable
  // with the CTEM signals; the backend resolves the user from the token.
  const [relatedToFilter, setRelatedToFilter] = useUrlFilter('related_to', '')
  const mineActive = relatedToFilter === 'me'
  // My Work's My team (related_to=my_team): findings held by the caller's groups.
  const teamActive = relatedToFilter === 'my_team'
  const setMineFilter = useCallback(
    (on: string) => setRelatedToFilter(on === 'true' ? 'me' : ''),
    [setRelatedToFilter]
  )

  // Old page links (assetId, sources, priority, kev, reachable, mine, cve,
  // rule, a table-format sort) are rewritten to the API names once, in place.
  useEffect(() => {
    const migrated = migrateLegacyParams(
      new URLSearchParams(window.location.search),
      FINDINGS_LEGACY_URL_ALIASES,
      SORTABLE_COLUMNS
    )
    if (!migrated) return
    replaceUrlSearch(migrated)
  }, [])
  const kevActive = kevFilter === 'true'
  const reachableActive = reachableFilter === 'true'
  const branchOnlyActive = branchOnlyFilter === 'true'
  const severities = useMemo(
    () =>
      severityParam.filter((v): v is FacetSeverity =>
        (SEVERITY_LEVELS as readonly string[]).includes(v)
      ),
    [severityParam]
  )
  const statuses = useMemo(() => statusParam.filter((v) => v !== 'all'), [statusParam])
  const priorityClasses = useMemo(
    () => priorityParam.filter((v) => /^p[0-3]$/i.test(v)).map((v) => v.toUpperCase()),
    [priorityParam]
  )

  // Debounce so typing doesn't fire a backend list request per keystroke.
  const debouncedSearch = useSearchQuery(searchQuery).term
  // Server-side pagination state. The list is fetched one page at a time from
  // the API (was: fetch first 100 + client-paginate, which capped the table at
  // 100 rows even when the tenant had thousands of findings).
  // The whole view is in the URL — tab, page, page size and sort as well as
  // filters — so any screen of this list can be shared or bookmarked.
  const list = useListParams({ pageSizes: PAGE_SIZES })
  const { pagination, setPagination, setPage } = list
  // No tabs: grouping is a view of the same findings ("Group by"), and the
  // verification queue is reached from its metric. Legacy ?tab= links map over.
  const [tabParam, setTabParam] = useUrlFilter('tab', '')
  const [groupParam, setGroupParam] = useUrlFilter('group', '')
  const [viewParam, setViewParam] = useUrlFilter('view', '')
  useEffect(() => {
    if (tabParam === 'groups') setGroupParam('cve_id')
    if (tabParam === 'pending') setViewParam('verify')
    if (tabParam) setTabParam('')
  }, [tabParam, setTabParam, setGroupParam, setViewParam])
  const groupBy = (GROUP_BY_DIMENSIONS as string[]).includes(groupParam)
    ? (groupParam as GroupByDimension)
    : null
  const verifyView = viewParam === 'verify'
  // How many queue findings have no CVE (the by-CVE groups do not hold them).
  const [verifyNoCveTotal, setVerifyNoCveTotal] = useState(0)
  // A saved view (D15) lives in the same param as its id; the API applies its
  // filter, with any filter in the URL on top, as the viewer.
  const savedId = savedViewId(viewParam)
  // Once a query text other than the view's own is applied, the URL holds the
  // whole filter and the view stays only as where the list came from
  // (`from_view=<id>`): its conditions are never sent a second time, and the
  // title still names it, as changed.
  const fromViewId = savedId ? undefined : savedViewId(searchParams.get(FROM_VIEW_PARAM))
  const baseViewId = savedId ?? fromViewId
  // Opening a saved view replaces the URL's filters with the view (and its
  // grouping); clearing it goes back to the plain list.
  const openSavedView = useCallback((view: SavedView | null) => {
    if (!view) {
      replaceUrlSearch(new URLSearchParams())
      return
    }
    const q = new URLSearchParams({ view: view.id })
    if (view.group_by) q.set('group', view.group_by)
    // The view opens in the search mode it was saved in.
    replaceUrlSearch(withQueryMode(q, viewOpensInQueryMode(view)))
  }, [])
  const {
    views: savedViewList,
    isLoading: savedViewsLoading,
    error: savedViewsError,
  } = useSavedViews('findings', !!baseViewId)
  const openView = savedViewList.find((v) => v.id === baseViewId)

  // asset_id and scan_id (a scan run's "View all findings") are read above.
  // A CVE group's "View": the list narrowed to that CVE (search does not match
  // the CVE id, so it cannot stand in for this).
  const [cveParam] = useUrlFilter('cve_id', '')
  // A rule group's "View": the list narrowed to that scanner rule (nuclei
  // template, semgrep rule, misconfiguration check, secret rule).
  const [ruleParam] = useUrlFilter('rule_id', '')
  // The other group dimensions' drill-down filters (research 24 P0-1): every
  // group row's View opens the list narrowed to it.
  const [familyParam] = useUrlFilter('family', '')
  const [findingTypeParam] = useUrlFilter('finding_type', '')
  const [componentParam] = useUrlFilter('component_id', '')
  const [ownerParam] = useUrlFilter('asset_owner_id', '')
  const [ownerNullParam] = useUrlFilter('asset_owner_id_null', '')
  // An asset group's links (its findings tab, its severity breakdown).
  const [assetGroupParam] = useUrlFilter('asset_group_id', '')
  // The dashboard's "crown jewels exposed" (findings on crown jewels).
  const [crownJewelParam] = useUrlFilter('asset_crown_jewel', '')
  const crownJewelActive = crownJewelParam === 'true'
  // "Assign to owners" links its "No owner" queue here.
  const [noOwnerParam] = useUrlFilter('no_owner', '')
  const noOwnerActive = noOwnerParam === 'true'
  const ownerUnassigned = ownerNullParam === 'true'
  // Bumped after a change, so the grouped view reloads its groups and rows.
  const [groupsReloadKey, setGroupsReloadKey] = useState(0)
  const [autoAssignOpen, setAutoAssignOpen] = useState(false)
  const [hasUnassignedGroup, setHasUnassignedGroup] = useState(false)
  const [sortParam, setSortParam] = useUrlFilter('sort', '')
  // No sort in the URL: the server's order (priority first), shown on the
  // Priority header so the sorted column is announced at rest.
  const sorting = useMemo<SortingState>(() => {
    const parsed = parseSortParam(sortParam)
    return parsed.length > 0 ? parsed : DEFAULT_SORTING
  }, [sortParam])
  // The URL holds the API sort (e.g. `-created_at` or `severity,-created_at`).
  const handleSortingChange = useCallback(
    (next: SortingState) =>
      setSortParam(sameSorting(next, DEFAULT_SORTING) ? '' : (toApiSort(next) ?? '')),
    [setSortParam]
  )
  // Filter panel: closed by default so the table gets the width; the viewer's
  // choice is remembered (a per-browser convenience, safe to lose).
  const [filtersOpen, setFiltersOpen] = useFilterPanelOpen(FILTERS_OPEN_KEY)
  const { t, locale } = useTranslation()
  const severityLabel = useSeverityLabel()
  // The built-in views with their counts in the default practice: they name the
  // list, count what Triage opens, and say whether this person's work views show
  // informational findings.
  const {
    data: quickViewData,
    isLoading: quickViewsLoading,
    error: quickViewsError,
  } = useFindingQuickViews(urlSettled)
  // In another practice the view picker counts there, asked when it opens.
  const [pickerWanted, setPickerWanted] = useState(false)
  const { data: practiceViewData } = useFindingQuickViews(
    urlSettled && pickerWanted && practiceView !== DEFAULT_PRACTICE_VIEW,
    practiceView
  )
  const pickerCounts = practiceView === DEFAULT_PRACTICE_VIEW ? quickViewData : practiceViewData
  // Informational findings (info and none): the work views leave them out
  // unless the person's preference or the organization's default includes
  // them, the URL's `informational` overrides that for this view, and an
  // explicit severity always wins (server/docs/architecture/findings-work-views.md).
  const includeInformational = quickViewData?.include_informational ?? false
  // A list derived from a saved view keeps the view's scope rule: the text
  // is the whole filter, with no default of the plain list under it.
  const hideInfo = !baseViewId && informationalHidden(searchParams, includeInformational)
  const informationalShownForView =
    !baseViewId &&
    !hideInfo &&
    searchParams.get(INFORMATIONAL_PARAM) === 'true' &&
    defaultHidesInformational(searchParams, includeInformational)
  // `informational=only`: the list the second number of the open findings card opens.
  const informationalOnly = searchParams.get(INFORMATIONAL_PARAM) === INFORMATIONAL_ONLY
  // Findings on out-of-scope assets are left out unless the URL asks for them.
  const scopeView = outOfScopeView(searchParams)
  const setHideInfo = useCallback(
    (value: boolean) =>
      replaceUrlSearch(
        withInformational(new URLSearchParams(window.location.search), value, includeInformational)
      ),
    [includeInformational]
  )
  const showEveryFinding = useCallback(() => {
    const next = new URLSearchParams(window.location.search)
    next.delete(INFORMATIONAL_PARAM)
    replaceUrlSearch(next)
  }, [])
  const [filterSheetOpen, setFilterSheetOpen] = useState(false)
  const [markFixedGroup, setMarkFixedGroup] = useState<FindingGroup | null>(null)
  const [ticketFinding, setTicketFinding] = useState<Finding | null>(null)
  // Findings selected to spin up (or join) a remediation task. Non-null = dialog open.
  const [remedFindings, setRemedFindings] = useState<{ id: string; title: string }[] | null>(null)
  const { hasPermission } = usePermissions()
  // The gate of POST /findings/imports (the API stays authoritative).
  const canImport =
    hasPermission('findings:write') &&
    hasPermission('assets:write') &&
    hasPermission('assets:import')
  const openImportForm = useCallback(() => setImportDialogOpen(true), [])
  useOpenForm('import', canImport, openImportForm)
  // "New finding" from the Create menu or its "c f" chord.
  const openCreateForm = useCallback(() => setCreateDialogOpen(true), [])
  useOpenForm('finding', hasPermission('findings:write'), openCreateForm)
  // Both are Phase-3 gated modules embedded in this (findings) page: the "Create
  // Jira Ticket" action hits the integrations module, and "Add to remediation"
  // hits the remediation module. Hide + skip-fetch when disabled (fail-open on
  // OSS where no modules are reported).
  const remediationEnabled = useModuleEnabled('remediation')
  const aiUsable = useAIUsable()
  // Findings to give to the AI. Non-null = dialog open.
  const [aiSelection, setAISelection] = useState<CheckSelection | null>(null)
  // "Create task from these filters": the list filter becomes query text on
  // the server (the same filter registry), then the query-task dialog opens.
  const canQueryTask =
    remediationEnabled &&
    hasPermission(Permission.RemediationWrite) &&
    hasPermission(Permission.FindingsRead)
  const [taskQuery, setTaskQuery] = useState<{ query: string; ignored: string[] } | null>(null)
  const canCreateTicket = useCanCreateTicket()
  // The row menu offers a change only to someone the API lets make it (the
  // gates of POST /findings/{id}/assign and PATCH /findings/{id}/status).
  const canAssignOne = hasPermission(Permission.FindingsAssign)
  const canChangeStatusOne =
    hasPermission(Permission.FindingsStatus) || hasPermission(Permission.FindingsFixApply)
  // Triage mode decides findings: a fixer has nothing to decide there.
  const canTriageFindings = hasPermission(Permission.FindingsStatus)

  // Statuses hidden from default dashboard view (pentest WIP, not ready for visibility)
  const HIDDEN_STATUSES = useMemo(() => [...FINDINGS_LIST_HIDDEN_STATUSES], [])

  // Build API filters
  // The source catalog is data, not a hardcoded list. The previous inline list
  // had drifted: it omitted cspm, which live findings actually use, so those
  // findings could not be filtered for at all.
  // Fetched when the Source filter is opened (or a source is already picked),
  // not with every page load.
  const [sourcesWanted, setSourcesWanted] = useState(false)
  const { data: sourceCatalog } = useFindingSourcesApi(
    undefined,
    sourcesWanted || sourceFilter.length > 0
  )

  const sourceGroups = useMemo(() => {
    const grouped = groupFindingSourcesByCategory(sourceCatalog?.data ?? [])
    return Array.from(grouped.entries()).map(([code, group]) => ({
      code,
      // The catalog sends English category names; known codes are translated.
      label: t(`findings.sourceCategory.${code}`, group.label),
      options: group.options,
      codes: group.options.map((o) => o.value),
    }))
  }, [sourceCatalog?.data, t])

  const toggleSource = useCallback(
    (code: string) => {
      // Functional update, not a read of `sourceFilter` from render scope: two
      // toggles resolved against the same snapshot would lose the first.
      setSourceFilter((prev) =>
        prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]
      )
    },
    [setSourceFilter]
  )

  const toggleSla = useCallback(
    (code: string) => {
      setSlaFilter((prev) =>
        prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]
      )
    },
    [setSlaFilter]
  )

  // Any filter change resets to the first page — otherwise a user on page 8 of
  // "All" who picks a filter with only 2 pages would sit on an empty page.
  // Keyed on the filter *values*, so the first render (reading a shared link
  // with ?page=3) is not reset — only a later filter change is.
  // Columns and density are part of the view: the URL holds a choice only
  // while it differs from what the open view (or the list's default) shows,
  // and the saved view stores them.
  const viewColumns = openView?.columns
  const baselineColumns = useMemo(
    () =>
      viewColumns && viewColumns.length > 0 ? readSavedColumns(viewColumns) : defaultColumns(),
    [viewColumns]
  )
  const columnsParam = useUrlParam('columns')
  const shownColumns = useMemo(
    () => parseColumnsParam(columnsParam) ?? baselineColumns,
    [columnsParam, baselineColumns]
  )
  const columnVisibility = useMemo(() => visibilityOf(shownColumns), [shownColumns])
  const onColumnVisibilityChange = useCallback(
    (next: VisibilityState) => {
      const list = visibleFrom(next)
      const params = new URLSearchParams(window.location.search)
      if (sameColumns(list, baselineColumns)) params.delete('columns')
      else params.set('columns', serializeColumns(list))
      replaceUrlSearch(params)
    },
    [baselineColumns]
  )
  const densityParam = useUrlParam('density')
  // The URL and the saved view hold the stored word of a density
  // (decodeDensity / encodeDensity); the table gets the level.
  const urlDensity =
    densityParam === 'compact' || densityParam === 'comfortable' || densityParam === 'spacious'
      ? densityParam
      : undefined
  const viewDensity =
    openView?.density === 'compact' ||
    openView?.density === 'comfortable' ||
    openView?.density === 'spacious'
      ? openView.density
      : undefined
  const onDensityChange = useCallback(
    (level: TableDensity) => {
      const next = encodeDensity(level)
      const params = new URLSearchParams(window.location.search)
      if (next === viewDensity) params.delete('density')
      else params.set('density', next)
      replaceUrlSearch(params)
    },
    [viewDensity]
  )

  // Filters in the URL that the page does not draw itself (an EPSS floor, a
  // port, a tag...). They go to the API as they are; the filter contract names
  // them, so it is loaded when the URL holds one, or when the picker opens.
  const unownedParams = useMemo(
    () =>
      Array.from(new Set(searchParams.keys())).filter(
        (k) =>
          !NON_FILTER_PARAMS.has(k) && !OWNED_FILTER_PARAMS.has(k) && !CONTEXT_FILTER_PARAMS.has(k)
      ),
    [searchParams]
  )
  const [pickerOpen, setPickerOpen] = useState(false)
  // A chip's editor is open: it needs the contract as Add filter does.
  const [chipEditorOpen, setChipEditorOpen] = useState(false)
  const {
    contract: loadedContract,
    isLoading: contractLoading,
    error: contractError,
  } = useFindingFilterContract(pickerOpen || chipEditorOpen || unownedParams.length > 0)
  const filterContract = useMemo(() => withOwnedFields(loadedContract), [loadedContract])
  const unknownParams = useMemo(
    () =>
      loadedContract
        ? readFilters(searchParams, filterContract, CONTEXT_FILTER_PARAMS).unknown
        : [],
    [loadedContract, filterContract, searchParams]
  )
  const extraParams = useMemo(() => {
    const extra: Record<string, string> = {}
    for (const k of unownedParams) {
      // Once the contract is known, a param it does not know is shown as an
      // unknown filter and kept out of the request, so the list still loads.
      if (unknownParams.includes(k)) continue
      const v = searchParams.get(k)
      if (v) extra[k] = v
    }
    return extra
  }, [unownedParams, unknownParams, searchParams])
  const extraKey = JSON.stringify(extraParams)

  // The rows' data set (filters and search); the sort is not part of it.
  const dataSetKey = [
    assetIdFilter,
    scanIdFilter,
    cveParam,
    ruleParam,
    familyParam,
    findingTypeParam,
    componentParam,
    ownerParam,
    ownerNullParam,
    assetGroupParam,
    crownJewelActive,
    noOwnerActive,
    groupParam,
    viewParam,
    lens,
    practiceView,
    severities.join(),
    hideInfo,
    scopeView,
    statuses.join(),
    sourceFilter.join(),
    priorityClasses.join(),
    kevActive,
    reachableActive,
    branchOnlyActive,
    mineActive,
    teamActive,
    slaFilter.join(),
    turnFilter.join(),
    pendingApprovalParam,
    acceptanceExpiresParam,
    extraKey,
    debouncedSearch,
  ].join('|')
  const filterKey = `${dataSetKey}|${sortParam}`
  // The rows a selection was made on: one page of one filtered, sorted list.
  // Any change of page, page size, filter, search, sort or view starts with
  // nothing selected, so a bulk action only ever reaches rows on screen.
  const selectionScope = `${pagination.pageIndex}|${pagination.pageSize}|${filterKey}`
  useEffect(() => {
    setBulkSelection((prev) => (prev ? null : prev))
  }, [selectionScope])

  // The filter the current page number belongs to. While a new filter waits
  // for its page reset (the effect below), the list already asks page 1:
  // asking the old page first sent the list request twice (research/81).
  // Recorded only once the URL is this page's: a key taken from the previous
  // page's params would read as a filter change and reset a linked ?page=3.
  const [pagedFilterKey, setPagedFilterKey] = useState<string | null>(null)
  const filterChanged = pagedFilterKey !== null && pagedFilterKey !== filterKey
  useEffect(() => {
    if (!urlSettled) return
    if (pagedFilterKey === null) {
      setPagedFilterKey(filterKey)
      return
    }
    if (!filterChanged) return
    setPagedFilterKey(filterKey)
    setPage(1)
  }, [urlSettled, pagedFilterKey, filterChanged, filterKey, setPage])

  const apiFilters = useMemo((): FindingApiFilters => {
    const filters: FindingApiFilters = {
      page: filterChanged ? 1 : pagination.pageIndex + 1,
      per_page: pagination.pageSize,
    }
    if (assetIdFilter) filters.asset_id = assetIdFilter
    if (scanIdFilter) filters.scan_id = scanIdFilter
    if (cveParam) filters.cve_ids = [cveParam]
    if (ruleParam) filters.rule_id = ruleParam
    if (familyParam) filters.families = [familyParam]
    if (findingTypeParam) filters.finding_types = [findingTypeParam]
    if (componentParam) filters.component_id = componentParam
    if (ownerParam) filters.asset_owner_id = ownerParam
    if (ownerUnassigned) filters.asset_owner_unassigned = true
    if (assetGroupParam) filters.asset_group_id = assetGroupParam
    if (crownJewelActive) filters.asset_crown_jewel = true
    if (noOwnerActive) filters.no_owner = true
    if (severities.length > 0) filters.severities = severities
    if (hideInfo) filters.informational = false
    if (informationalOnly) filters.informational = true
    if (scopeView !== 'exclude') filters.out_of_scope = scopeView
    if (savedId) filters.view = savedId
    if (!savedId || rawLens) filters.state = lens
    if (statuses.length > 0) {
      filters.statuses = statuses as NonNullable<FindingApiFilters['statuses']>
    } else if (!baseViewId) {
      // (A saved view carries its own status scope, and so does the text
      // applied in its place.)
      // Default: exclude draft/in_review (pentest WIP not ready for dashboard)
      filters.exclude_statuses = HIDDEN_STATUSES
    }
    if (sourceFilter.length > 0) {
      filters.sources = sourceFilter as NonNullable<FindingApiFilters['sources']>
    }
    if (debouncedSearch.trim()) {
      filters.search = debouncedSearch.trim()
    }
    // CTEM prioritization filters (RFC-017) — independent and stackable. Each
    // applies together (AND), mirroring how the backend FindingFilter combines
    // PriorityClasses + IsInKEV + IsReachable + SLAStatuses.
    if (priorityClasses.length > 0) filters.priority_classes = priorityClasses
    if (sortParam) filters.sort = sortParam
    if (kevActive) filters.is_in_kev = true
    if (reachableActive) filters.is_reachable = true
    if (branchOnlyActive) filters.branch_only = true
    if (mineActive) filters.assigned_to_me = true
    if (teamActive) filters.related_to = 'my_team'
    if (slaFilter.length > 0) filters.sla_statuses = slaFilter
    if (turnFilter.length > 0) filters.turns = turnFilter
    if (pendingApprovalFilter !== undefined) filters.pending_approval = pendingApprovalFilter
    if (!savedId || rawPractice) Object.assign(filters, practiceViewParams(practiceView))
    if (Object.keys(extraParams).length > 0) filters.extra = extraParams
    if (acceptanceExpiresParam) filters.acceptance_expires_at_lte = acceptanceExpiresParam
    if (fqParam) filters.fq = fqParam
    // (`from_view` is page state: no request carries it.)
    return filters
  }, [
    fqParam,
    assetIdFilter,
    scanIdFilter,
    cveParam,
    ruleParam,
    familyParam,
    findingTypeParam,
    componentParam,
    ownerParam,
    ownerUnassigned,
    assetGroupParam,
    crownJewelActive,
    noOwnerActive,
    severities,
    hideInfo,
    informationalOnly,
    scopeView,
    statuses,
    sourceFilter,
    priorityClasses,
    kevActive,
    reachableActive,
    branchOnlyActive,
    mineActive,
    teamActive,
    slaFilter,
    turnFilter,
    pendingApprovalFilter,
    acceptanceExpiresParam,
    extraParams,
    debouncedSearch,
    HIDDEN_STATUSES,
    pagination,
    filterChanged,
    sortParam,
    savedId,
    baseViewId,
    lens,
    rawLens,
    practiceView,
    rawPractice,
  ])
  // The list's filter as a selection ("Select all N that match"), or null when
  // the list cannot be selected by filter (a saved view, a query only the list
  // resolves).
  const matchingFilter = useMemo(
    () => selectionFilter(buildFindingsQuery(apiFilters)),
    [apiFilters]
  )

  // The total stops at 10,000 ("10,000+"), so the list never waits for a count
  // of a whole organization.
  const listFilters = useMemo(
    (): FindingApiFilters => ({ ...apiFilters, count: 'capped' }),
    [apiFilters]
  )

  // The stats describe the page's scope: every finding the caller may see
  // (their data scope applies server-side), narrowed only by the context
  // filters the page was opened with (an asset, a scan run, a CVE or rule
  // group's "View", the other group drill-downs). They give the empty state
  // its organization total and the count of findings the filters hide; the
  // sidebar's quick views carry the per-view counts. The key holds no facet,
  // search or state, so filtering sends no stats request (research/81).
  const overviewStatsFilters = useMemo(
    (): FindingStatsFilters => ({
      state: 'all',
      exclude_statuses: HIDDEN_STATUSES,
      // The scope the verification queue shares with its count.
      ...queueContextFilters(apiFilters),
    }),
    [HIDDEN_STATUSES, apiFilters]
  )
  // The context filters as the chips read them.
  const contextFilterValues = {
    assetId: assetIdFilter,
    scanId: scanIdFilter,
    cveId: cveParam,
    ruleId: ruleParam,
    family: familyParam,
    findingType: findingTypeParam,
    componentId: componentParam,
    ownerId: ownerParam,
    ownerUnassigned,
    assetGroupId: assetGroupParam,
    crownJewel: crownJewelActive,
    noOwner: noOwnerActive,
  }
  const hasContextScope = hasFindingContextFilters(contextFilterValues)
  // keepPreviousData: a context change keeps the numbers until the new ones arrive.
  const {
    data: findingStats,
    isLoading: statsLoading,
    mutate: mutateOverviewStats,
  } = useFindingStatsApi(overviewStatsFilters, {
    // The overview numbers cannot carry an fq filter: they would count a
    // wider set, so they are not shown for it.
    enabled: urlSettled && !fqParam,
    keepPreviousData: true,
  })
  const statsFailed = !findingStats && !statsLoading
  // A change moves findings between views: the sidebar counts reload with the stats.
  const mutateStats = useCallback(
    () => Promise.all([mutateOverviewStats(), refreshFindingQuickViews()]),
    [mutateOverviewStats]
  )

  // When the list last answered, and the request that failed last (both by
  // request key, from the list's own responses: no extra request, no timer).
  // A refetch that fails for the request whose rows are on screen keeps them
  // and says how old they are; a failure of another request is a load error.
  const [listRead, setListRead] = useState<{ key: string; at: number } | null>(null)
  const [listFailedKey, setListFailedKey] = useState<string | null>(null)
  // The flat list. The grouped and verification views render their own rows,
  // so the flat page is not fetched while one of them is shown.
  const {
    data: findingsResponse,
    error,
    isLoading: findingsLoading,
    isValidating: findingsValidating,
    mutate: mutateFindingsList,
  } = useFindingsApi(listFilters, {
    keepPreviousData: true,
    enabled: urlSettled && !groupBy && !verifyView,
    onSuccess: (_data, key) => {
      setListRead({ key, at: Date.now() })
      setListFailedKey(null)
    },
    // The failure shows inline in the table area (with Retry); the default
    // handler would add a toast saying the same thing.
    onError: (_err, key) => setListFailedKey(key),
  })
  // The read was refused: nothing of the list is shown or offered.
  const listForbidden = accessStateOf(error) === 'no_access'
  const listRefetchFailed =
    !!error && !listForbidden && !!findingsResponse && !!listRead && listRead.key === listFailedKey
  // A read that failed with no rows of its own to keep: the inline alert.
  const listLoadFailed = !!error && !listForbidden && !listRefetchFailed
  const listReadAt = useMemo(() => (listRead ? new Date(listRead.at) : undefined), [listRead])
  // The list answered without a usable total: the count says so instead of 0.
  const countUnknown =
    !!findingsResponse && (typeof findingsResponse.total !== 'number' || findingsResponse.total < 0)
  // Every refresh after a change also reloads the grouped view's groups and rows.
  const mutateFindings = useCallback(() => {
    setGroupsReloadKey((k) => k + 1)
    return mutateFindingsList()
  }, [mutateFindingsList])

  // Which practices hold findings, for the practice menu: asked after the rows,
  // which never wait for it.
  const practiceCounts = usePracticeCounts(apiFilters, {
    enabled: urlSettled && !verifyView && (!!groupBy || !!findingsResponse),
  })

  // Transform API data to UI format
  const findings = useMemo(() => {
    if (!findingsResponse?.data) return []
    return findingsResponse.data.map(transformApiToUiFinding)
  }, [findingsResponse])

  const bulkPendingText = (() => {
    const count = selectedTotal
    if (!bulkPending) return { title: '', desc: '', button: '' }
    if (bulkPending.kind === 'assign') {
      const name = bulkPending.user.name
      return {
        title:
          count === 1
            ? t('confirm.finding.bulkAssignTitleOne', 'Assign 1 finding to {name}?', { name })
            : t('confirm.finding.bulkAssignTitle', 'Assign {count} findings to {name}?', {
                count,
                name,
              }),
        desc: t(
          'confirm.finding.bulkAssignDesc',
          '{name} is notified and becomes the assignee. A finding that already has an assignee is reassigned, and a finding {name} cannot read is skipped.',
          { name }
        ),
        button:
          count === 1
            ? t('confirm.finding.bulkAssignButtonOne', 'Assign 1 finding')
            : t('confirm.finding.bulkAssignButton', 'Assign {count} findings', { count }),
      }
    }
    const status =
      bulkPending.status === 'confirmed'
        ? t('findings.status.confirmed', 'Confirmed')
        : t('findings.status.in_progress', 'In progress')
    return {
      title:
        count === 1
          ? t('confirm.finding.bulkStatusTitleOne', 'Mark 1 finding as {status}?', { status })
          : t('confirm.finding.bulkStatusTitle', 'Mark {count} findings as {status}?', {
              count,
              status,
            }),
      desc: t(
        'confirm.finding.bulkStatusDesc',
        "The status change is recorded in each finding's activity. A finding that cannot move to this status is skipped and listed afterwards. You can change the status again later."
      ),
      button:
        count === 1
          ? t('confirm.finding.bulkStatusButtonOne', 'Mark 1 finding {status}', { status })
          : t('confirm.finding.bulkStatusButton', 'Mark {count} findings {status}', {
              count,
              status,
            }),
    }
  })()
  // Bulk actions need findings:bulk_update and the single-item permission of
  // each action (the API checks both); selection is offered only when at least
  // one bulk action is.
  const canBulkUpdate = hasPermission(Permission.FindingsBulkUpdate)
  const canBulkAssign = canBulkUpdate && hasPermission(Permission.FindingsAssign)
  const canBulkStatus = canBulkUpdate && hasPermission(Permission.FindingsStatus)
  const canBulkRemediate = hasPermission('findings:remediation:write') && remediationEnabled
  // Dismiss (false positive or accepted risk) needs findings:bulk_update and
  // findings:write; who decides alone is the server's call, per finding.
  const canBulkDismiss = canBulkUpdate && hasPermission(Permission.FindingsWrite)
  // The API asks for the same three, and for ai:runs:read to see the answers.
  const canGiveToAI =
    aiUsable &&
    canBulkDismiss &&
    hasPermission(Permission.AITriageTrigger) &&
    hasPermission(Permission.AITriageRead)
  const canSelect = canBulkAssign || canBulkStatus || canBulkRemediate || canBulkDismiss
  // One bulk write at a time (a double click must not send two).
  const [bulkBusy, setBulkBusy] = useState(false)

  const handleRefresh = async () => {
    // Each request once: the list, the stats and the sidebar counts. (A blanket
    // invalidation of every /findings key here sent all of them a second time.)
    // The button spins while this runs; the list itself shows the result.
    await Promise.all([mutateFindings(), mutateStats()])
  }

  const openTaskFromFilters = useCallback(async () => {
    const endpoint = buildFindingsEndpoint(apiFilters)
    const params = endpoint.includes('?') ? endpoint.slice(endpoint.indexOf('?') + 1) : ''
    try {
      setTaskQuery(await taskQueryApi.fromFilters(params))
    } catch {
      setTaskQuery({ query: '', ignored: [] })
    }
  }, [apiFilters])
  // Export runs on the server only (findings:export): every finding the
  // filter selects, in the list's sort, scoped and audit-logged, up to the
  // cap the API states. Without the permission there is no Export control.
  const canExport = hasPermission(Permission.FindingsExport)
  const [exporting, setExporting] = useState(false)
  // A CSV opens with its columns in words (Title, Priority, Known exploited)
  // in the console's language; "raw column names" keeps the API's names for
  // scripts that read them. JSON keys are always the API's.
  const handleExport = async (format: 'csv' | 'ndjson', rawColumnNames = false) => {
    if (exporting) return
    setExporting(true)
    try {
      const { maxRows } = await downloadFindingsExport(
        buildFindingsExportUrl(apiFilters, format),
        format,
        rawColumnNames
          ? {}
          : {
              columnLabel: (column) =>
                column in FINDINGS_EXPORT_COLUMN_LABELS
                  ? t(`findings.export.column.${column}`, FINDINGS_EXPORT_COLUMN_LABELS[column])
                  : undefined,
            }
      )
      const listTotal = findingsResponse?.total
      const listCapped = findingsResponse?.total_capped === true
      if (exportTruncated(listTotal, maxRows, listCapped)) {
        toast.warning(
          listCapped
            ? t(
                'findings.export.truncatedMore',
                'Only the first {max} were exported. More findings match.',
                {
                  max: formatNumber(maxRows ?? 0),
                }
              )
            : t('findings.export.truncated', 'Exported the first {max} of {total} findings', {
                max: formatNumber(maxRows ?? 0),
                total: formatNumber(listTotal ?? 0),
              }),
          {
            description: t(
              'findings.export.truncatedHint',
              'One export holds at most {max} findings. Narrow the filters to export the rest.',
              { max: formatNumber(maxRows ?? 0) }
            ),
          }
        )
      } else {
        toast.success(t('findings.export.done', 'Export downloaded'))
      }
    } catch (error) {
      const status = (error as { statusCode?: unknown }).statusCode
      if (status === 403) {
        toast.error(t('findings.export.forbidden', 'You cannot export findings'), {
          description:
            describePermissionDenied(errorDetails(error)) ??
            t(
              'findings.export.forbiddenHint',
              'Exporting needs the Export findings permission. Ask an organization administrator.'
            ),
        })
      } else if (status === 429) {
        toast.error(t('findings.export.busy', 'An export of yours is still running'), {
          description: t('findings.export.busyHint', 'Wait for it to finish, then try again.'),
        })
      } else {
        toast.error(
          getErrorMessage(error, t('findings.export.failed', 'The export failed. Try again.'))
        )
      }
    } finally {
      setExporting(false)
    }
  }

  // Bulk endpoints answer 200 even when the server refused some findings (for
  // example a change to false positive that needs approval), so the toast is
  // driven by the reported counts.
  const showBulkResult = (summary: BulkSummary) => {
    const opts = summary.description ? { description: summary.description } : undefined
    if (summary.kind === 'success') toast.success(summary.message, opts)
    else if (summary.kind === 'warning') toast.warning(summary.message, opts)
    else toast.error(summary.message, opts)
  }

  /**
   * A change to every finding the filter selects: the server applies it in the
   * caller's scope and reports what it skipped. A list that changed since the
   * count (409 SELECTION_CHANGED) is not applied: the user checks it again.
   */
  const runByFilter = async (
    verb: 'status' | 'assignee',
    body: Record<string, unknown>,
    action: 'assigned' | 'updated'
  ): Promise<boolean> => {
    if (!matchingFilter || bulkSelection?.kind !== 'filter') return false
    const op = await runFindingsBulkByFilter(verb, {
      filter: matchingFilter,
      expectedCount: bulkSelection.total,
      body,
    })
    if (op.status === 'running') {
      toast.info(
        t('findings.bulk.stillRunning', 'The change is still running; reload the list later')
      )
    } else if (op.status === 'stopped') {
      showBulkResult(summarizeStopped(op, t))
    } else if (op.status === 'failed' || op.status === 'interrupted') {
      toast.error(op.error || t('findings.bulk.statusFailed', 'Failed to update findings'))
    } else {
      showBulkResult(summarizeBulkResult(operationAsBulkResult(op), op.total, action, t))
    }
    clearSelection()
    mutateFindings()
    mutateStats()
    return true
  }

  const bulkErrorMessage = (error: unknown, fallback: string) => {
    const e = error as { code?: string; details?: { count?: number } } | undefined
    if (e?.code === 'SELECTION_CHANGED') {
      return t(
        'findings.bulk.selectionChanged',
        'The list changed: {count} findings match now. Check the list and try again.',
        { count: formatNumber(e.details?.count ?? 0) }
      )
    }
    return getErrorMessage(error, fallback)
  }

  const handleBulkAssign = async (userId: string) => {
    const findingIds = selectedFindingIds
    if ((!byFilter && findingIds.length === 0) || !userId.trim() || bulkBusy) return

    setBulkBusy(true)
    try {
      if (byFilter) {
        await runByFilter('assignee', { user_id: userId.trim() }, 'assigned')
        return
      }
      // post() answers STEP_UP_REQUIRED with the shared re-authentication
      // dialog and retries once, and turns an error body into a message.
      const result = await post<BulkFindingResult>('/api/v1/findings/bulk/assign', {
        finding_ids: findingIds,
        user_id: userId.trim(),
      })
      showBulkResult(summarizeBulkResult(result, findingIds.length, 'assigned', t))
      clearSelection()
      mutateFindings()
    } catch (error) {
      if ((error as { code?: string })?.code === 'SELECTION_CHANGED') mutateFindings()
      toast.error(
        bulkErrorMessage(error, t('findings.bulk.assignFailed', 'Failed to assign findings'))
      )
    } finally {
      setBulkBusy(false)
    }
  }

  /** Returns whether the write went through (a failed bulk resolve keeps its note). */
  const handleBulkStatusChange = async (status: string, resolution?: string): Promise<boolean> => {
    if ((!byFilter && selectedFindingIds.length === 0) || bulkBusy) return false

    setBulkBusy(true)
    try {
      if (byFilter) {
        // The server checks every finding's move as it applies the change.
        return await runByFilter('status', { status, resolution }, 'updated')
      }
      // Dry run first (the API's transition engine): only the findings that
      // may move are sent; the others are reported with the reason. The
      // confirm dialog already ran it for this status and note.
      const dryRun = summarizeDryRun(
        t,
        bulkPreview?.status === status
          ? bulkPreview.results
          : await evaluateFindingTransitions(selectedFindingIds, status),
        { note: resolution }
      )
      const refusedText = dryRun.refused.map((r) => `${r.reason} (${r.count})`).join('; ')
      if (dryRun.allowed.length === 0) {
        toast.error(t('findings.bulk.noneCanMove', 'None of the selected findings can move'), {
          description: refusedText,
        })
        return false
      }
      if (dryRun.refused.length > 0) {
        toast.warning(
          t('findings.bulk.someCannotMove', '{count} of the selected findings cannot move', {
            count: selectedFindingIds.length - dryRun.allowed.length,
          }),
          { description: refusedText }
        )
      }
      const findingIds = dryRun.allowed
      // post() answers STEP_UP_REQUIRED (a bulk move to a closing status) with
      // the shared re-authentication dialog and retries once.
      const result = await post<BulkFindingResult>('/api/v1/findings/bulk/status', {
        finding_ids: findingIds,
        status,
        resolution,
      })
      showBulkResult(summarizeBulkResult(result, findingIds.length, 'updated', t))
      clearSelection()
      mutateFindings()
      mutateStats()
      return true
    } catch (error) {
      if ((error as { code?: string })?.code === 'SELECTION_CHANGED') mutateFindings()
      toast.error(
        bulkErrorMessage(error, t('findings.bulk.statusFailed', 'Failed to update findings'))
      )
      return false
    } finally {
      setBulkBusy(false)
    }
  }

  const handleRowClick = useCallback((finding: Finding) => {
    setSelectedFinding(finding)
    setDrawerOpen(true)
  }, [])

  // j / k move through the list while the drawer is open; the open finding
  // is in the URL hash so the address can be shared and reopens it.
  useDrawerKeyboardNav({
    open: drawerOpen,
    items: findings,
    currentId: selectedFinding?.id,
    onSelect: setSelectedFinding,
  })
  // The open finding's place in the list ("3 of 418"): its row on this page
  // plus the page's offset, of the total the title row counts. A finding that
  // is not a row of the page (a shared link, a row of a grouped view) has none.
  const drawerListNav = useMemo(
    () =>
      findingListPosition({
        items: findings,
        currentId: drawerOpen ? selectedFinding?.id : undefined,
        page: findingsResponse?.page,
        perPage: findingsResponse?.per_page,
        total: findingsResponse?.total,
        totalCapped: findingsResponse?.total_capped,
        onSelect: setSelectedFinding,
      }),
    [findings, drawerOpen, selectedFinding?.id, findingsResponse]
  )
  const [deepLinkId] = useState(() => readFindingHash())
  const { data: deepLinked } = useFindingApi(deepLinkId && !selectedFinding ? deepLinkId : null)
  useEffect(() => {
    if (deepLinked && !selectedFinding) {
      setSelectedFinding(transformApiToUiFinding(deepLinked))
      setDrawerOpen(true)
    }
  }, [deepLinked, selectedFinding])
  useEffect(() => {
    writeFindingHash(drawerOpen && selectedFinding ? selectedFinding.id : null)
  }, [drawerOpen, selectedFinding])

  // The drawer writes status, severity and assignee itself (with its own toast
  // and Undo); the page only refreshes the list. Writing again here sent every
  // change twice and showed two toasts.
  const refreshAfterDrawerChange = useCallback(() => {
    mutateFindings()
    mutateStats()
  }, [mutateFindings, mutateStats])

  const handleDeleteClick = (finding: Finding) => {
    setFindingToDelete(finding)
    setDeleteDialogOpen(true)
  }

  const handleDeleteConfirm = async () => {
    if (!findingToDelete) return

    setIsDeleting(true)
    try {
      // del() answers STEP_UP_REQUIRED with the shared re-authentication dialog.
      await del(`/api/v1/findings/${encodeURIComponent(findingToDelete.id)}`)

      toast.success(t('findings.toast.deleted', 'Finding deleted'), {
        description: findingToDelete.title,
      })
      setDeleteDialogOpen(false)
      setFindingToDelete(null)
      mutateFindings()
      mutateStats()
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('findings.toast.deleteFailed', 'Failed to delete finding'))
      )
    } finally {
      setIsDeleting(false)
    }
  }

  // Open the "remediate findings" dialog, pre-filled from the selection: the name
  // is derived from the finding(s) and the priority from the highest severity, so
  // the mobilise step is one click from where a finding lives.
  const openRemediationFor = useCallback((selected: Finding[]) => {
    if (selected.length === 0) return
    setRemedFindings(selected.map((f) => ({ id: f.id, title: f.title })))
  }, [])

  const handleRowAction = useCallback(
    (action: FindingRowAction, finding: Finding) => {
      switch (action) {
        case 'view':
          handleRowClick(finding)
          break
        case 'remediate':
          openRemediationFor([finding])
          break
        case 'copy_id':
          // The menu closes, so a toast is the only place to say it worked;
          // a refused clipboard says so instead of claiming success.
          void copyToClipboard(finding.id).then((ok) =>
            ok
              ? toast.success(t('findings.toast.idCopied', 'Finding ID copied to clipboard'))
              : toast.error(t('findings.toast.copyFailed', 'Could not copy to the clipboard'))
          )
          break
        case 'copy_link':
          void copyToClipboard(shareableLink(`/findings/${finding.id}`)).then((ok) =>
            ok
              ? toast.success(t('findings.toast.linkCopied', 'Link copied to clipboard'))
              : toast.error(t('findings.toast.copyFailed', 'Could not copy to the clipboard'))
          )
          break
        case 'delete':
          handleDeleteClick(finding)
          break
        case 'create_ticket':
          setTicketFinding(finding)
          break
        case 'assign':
        case 'status':
        case 'false_positive':
          // These actions live in the detail drawer (assignee picker, status
          // select with approval flow). Open it focused on this finding rather
          // than firing a no-op.
          handleRowClick(finding)
          break
      }
    },
    [handleRowClick, openRemediationFor, t]
  )

  // Define columns for DataTable. Finding and Priority are always shown (a
  // list without its priority cannot be triaged); the rest follow the view.
  const columns: ColumnDef<Finding>[] = useMemo(() => {
    const cols: ColumnDef<Finding>[] = [
      {
        accessorKey: 'priorityClass',
        meta: {
          kind: 'priority',
          // Priority and the title identify the row: frozen while the table scrolls sideways.
          pin: 'start',
          label: t('findings.columns.priority', 'Priority'),
        },
        enableHiding: false,
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('findings.columns.priority', 'Priority')}
          />
        ),
        cell: ({ row }) => {
          // The class only (P0..P3, 60 wide); its word and SLA window are the
          // badge's name and tooltip.
          return <PriorityClassBadge priorityClass={row.original.priorityClass} />
        },
        filterFn: (row, id, value) => {
          return value.includes(row.getValue(id))
        },
      },
      {
        accessorKey: 'title',
        meta: {
          kind: 'name',
          pin: 'start',
          label: t('findings.columns.title', 'Title'),
          primary: true,
          // The product and what is wrong with it are the row's meaning, and
          // the frozen title was held at 420 px while the frame had room.
          maxWidth: 640,
          sizeReason:
            'a finding title names the product and the flaw; the frozen title was cut at 420 px while the frame had room',
        },
        enableSorting: false,
        enableHiding: false,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.columns.title', 'Title')} />
        ),
        cell: ({ row }) => {
          // Use hasDataFlow flag from API (populated via subquery in list view)
          // Fall back to checking dataFlow object for detail view compatibility
          const hasDataFlow =
            row.original.hasDataFlow || (row.original.dataFlow?.steps.length ?? 0) > 0

          return (
            // One line: the title (a link to the finding's page whose name
            // starts with the visible title: a plain click opens the drawer, a
            // modified or middle click the page in a new tab), then its id (the
            // CVE, else the rule). Under it, the asset and the place in it
            // while the Location column is hidden (titleTarget); the scanner
            // is in the drawer.
            <div className="min-w-0">
              <FindingTitleCell
                title={maskSensitiveText(displayTitle(row.original, t))}
                target={titleTarget(row.original.location, shownColumns)}
                onOpen={() => handleRowClick(row.original)}
                findingId={row.original.id}
                cve={row.original.cve}
                openLabel={t('findings.list.openRow', '{title}, view details', {
                  title: toDisplayText(row.getValue('title'), 300),
                })}
                chips={
                  <>
                    <FindingRowId
                      title={row.original.title}
                      cve={row.original.cve}
                      ruleId={row.original.ruleId}
                    />
                    <DuplicatesChip count={row.original.duplicatesMarked} interactive={false} />
                    {row.original.branchOnly && <BranchOnlyBadge />}
                    <OutOfScopeBadge
                      hidden={row.original.assetOutOfScope}
                      kind={row.original.assetOutOfScopeKind}
                    />
                    {hasDataFlow && (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <span className="inline-flex items-center gap-0.5 rounded-full bg-muted px-1.5 py-0.5 text-xs font-medium text-muted-foreground shrink-0">
                            <Route className="h-3 w-3" aria-hidden />
                            {t('findings.list.pathChip', 'Path')}
                          </span>
                        </TooltipTrigger>
                        <TooltipContent side="top" className="text-xs">
                          {t('findings.list.attackPath', 'Has attack path data')}
                        </TooltipContent>
                      </Tooltip>
                    )}
                  </>
                }
                // On the second line, so the title keeps its width.
                markers={
                  notSeenSince(row.original) ? (
                    <NotSeenChip finding={row.original} interactive={false} />
                  ) : undefined
                }
              />
            </div>
          )
        },
      },
      {
        id: 'asset',
        meta: {
          kind: 'asset',
          label: t('findings.list.location'),
        },
        enableSorting: false,
        accessorFn: (row) => row.assets[0]?.name || '-',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.list.location')} />
        ),
        cell: ({ row }) => <FindingAssetCell finding={row.original} />,
      },
      {
        accessorKey: 'severity',
        // An explicit id: column priority finds the column by it.
        id: 'severity',
        meta: {
          kind: 'severity',
          dropOrder: FINDINGS_DROP_ORDER.severity,
          label: t('findings.columns.severity', 'Severity'),
        },
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            // The header's short word (88 wide); Display names it in full.
            title={t('findings.columns.severityShort', 'Severity')}
          />
        ),
        cell: ({ row }) => <SeverityBadge severity={row.getValue('severity')} />,
        filterFn: (row, id, value) => {
          return value.includes(row.getValue(id))
        },
      },
      {
        id: 'signals',
        meta: {
          kind: 'signals',
          dropOrder: FINDINGS_DROP_ORDER.signals,
          label: t('findings.columns.exploitSignals', 'Signals and EPSS'),
        },
        enableSorting: false,
        header: () => t('findings.columns.exploitSignals', 'Signals and EPSS'),
        cell: ({ row }) => (
          <ExploitSignals
            variant="cell"
            isInKev={row.original.isInKev}
            kevDueDate={row.original.kevDueDate}
            kevRansomware={row.original.kevRansomware}
            epssScore={row.original.epssScore}
          />
        ),
      },
      {
        accessorKey: 'status',
        meta: { kind: 'status', label: t('findings.columns.status', 'Status') },
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.columns.status', 'Status')} />
        ),
        cell: ({ row }) => (
          // One line: a sub-status sits beside the status and gives way first.
          <span className="flex min-w-0 items-center gap-1 overflow-hidden whitespace-nowrap">
            <FindingStatusBadge status={row.getValue('status')} />
            <FindingSubStatus subStatusId={row.original.subStatusId} className="min-w-0 truncate" />
          </span>
        ),
        filterFn: (row, id, value) => {
          return value.includes(row.getValue(id))
        },
      },
      {
        accessorKey: 'slaStatus',
        id: 'slaStatus',
        meta: {
          kind: 'due',
          dropOrder: FINDINGS_DROP_ORDER.slaStatus,
          label: t('findings.columns.sla', 'Due / SLA'),
        },
        enableSorting: true,
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.columns.sla', 'Due / SLA')} />
        ),
        cell: ({ row }) => (
          <SlaDueChip
            status={row.original.slaStatus}
            deadline={row.original.slaDeadline}
            kevCapped={row.original.slaKevCapped}
          />
        ),
      },
      {
        id: 'why',
        meta: {
          kind: 'text',
          dropOrder: FINDINGS_DROP_ORDER.why,
          label: t('findings.columns.why', 'Why'),
          maxWidth: 320,
          sizeReason: 'one reason in a few words; the whole reason is the tooltip',
        },
        enableSorting: false,
        header: () => t('findings.columns.why', 'Why'),
        cell: ({ row }) => <FindingWhyCell reason={row.original.priorityClassReason} />,
      },
      {
        id: 'turn',
        meta: {
          kind: 'owner',
          dropOrder: FINDINGS_DROP_ORDER.turn,
          label: t('findings.filter.field.turn', 'Whose turn'),
        },
        enableSorting: false,
        header: () => t('findings.filter.field.turn', 'Whose turn'),
        cell: ({ row }) => (
          <FindingTurnPerson
            turn={row.original.turn}
            fixer={row.original.assignee}
            reviewer={row.original.reviewer}
          />
        ),
      },
      {
        id: 'lastChange',
        meta: {
          kind: 'date',
          dropOrder: FINDINGS_DROP_ORDER.lastChange,
          label: t('findings.columns.lastChange', 'Last change'),
        },
        enableSorting: false,
        header: () => t('findings.columns.lastChange', 'Last change'),
        cell: ({ row }) => <FindingLastChange size="cell" change={row.original.lastChange} />,
      },
      {
        id: 'source',
        // A classification chip: whole, never cut.
        meta: { kind: 'status', label: t('findings.columns.source', 'Source') },
        accessorFn: (row) => row.source || '-',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.columns.source', 'Source')} />
        ),
        cell: ({ row }) => (
          // How the finding was found: a classification, named in words.
          <Tag label={findingSourceText(t, row.original.source)} />
        ),
      },
      {
        accessorKey: 'createdAt',
        meta: { kind: 'date', label: t('findings.columns.created', 'Created') },
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('findings.columns.created', 'Created')} />
        ),
        cell: ({ row }) => (
          <span className="text-muted-foreground text-sm">
            {formatCalendarDate(row.getValue('createdAt'), locale)}
          </span>
        ),
      },
      {
        id: 'actions',
        meta: { kind: 'actions' },
        enableHiding: false,
        cell: ({ row }) => {
          const finding = row.original
          return (
            <FindingRowMenu
              title={finding.title}
              finding={finding}
              onAction={(action) => handleRowAction(action, finding)}
              canAssign={canAssignOne}
              canChangeStatus={canChangeStatusOne}
              canCreateTicket={canCreateTicket}
              canRemediate={hasPermission('findings:remediation:write') && remediationEnabled}
              canDelete={hasPermission('findings:delete')}
            />
          )
        },
      },
    ]
    return cols
  }, [
    handleRowAction,
    handleRowClick,
    hasPermission,
    remediationEnabled,
    canCreateTicket,
    canAssignOne,
    canChangeStatusOne,
    shownColumns,
    t,
    locale,
  ])

  // ---- Filter model shared by the facet panel, the chips and the metrics ----
  const setSeverities = (next: string[]) => setSeverityParam(next)
  const toggleIn = (list: string[], value: string) =>
    list.includes(value) ? list.filter((v) => v !== value) : [...list, value]

  // A plain function, not useCallback: this block sits below the early `error`
  // return, so a hook here would be conditional.
  const clearAllFilters = () => {
    setSeverityParam([])
    setStatusParam([])
    setPriorityParam([])
    setKevFilter('false')
    setReachableFilter('false')
    setBranchOnlyFilter('false')
    setSlaFilter([])
    setTurnParam([])
    setSourceFilter([])
    // Filters the page does not draw itself: every one of them goes.
    if (unownedParams.length > 0 || informationalOnly) {
      const next = new URLSearchParams(window.location.search)
      for (const k of unownedParams) next.delete(k)
      if (informationalOnly) next.delete(INFORMATIONAL_PARAM)
      replaceUrlSearch(next)
    }
    setMineFilter('false')
    setPendingApprovalParam('')
    setAcceptanceExpiresParam('')
    setSearchQuery('')
  }

  const statusLabel = (v: string) => {
    const cfg = FINDING_STATUS_CONFIG[v as FindingStatus]
    if (!cfg) return v.replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase())
    return t(cfg.labelKey, cfg.label)
  }

  const activeCount =
    Number(mineActive) +
    Number(teamActive) +
    severities.length +
    statuses.length +
    priorityClasses.length +
    Number(kevActive) +
    Number(reachableActive) +
    Number(branchOnlyActive) +
    Number(pendingApprovalParam !== '') +
    Number(acceptanceExpiresParam !== '') +
    unownedParams.length +
    slaFilter.length +
    turnFilter.length +
    sourceFilter.length

  const shownAssignees = new Map(
    (findingsResponse?.data ?? []).flatMap((f) =>
      f.assigned_to && f.assigned_to_user?.name
        ? [[f.assigned_to, f.assigned_to_user.name] as const]
        : []
    )
  )
  const turnTitle = t('findings.filter.field.turn', 'Whose turn')
  const facetPanel = (
    <FacetPanel activeCount={activeCount} onClearAll={clearAllFilters}>
      <FacetToggle
        label={t('findings.facet.assignedToMe', 'Assigned to me')}
        description={t(
          'findings.facet.assignedToMeHint',
          "Yours, on assets you own, or your team's"
        )}
        checked={mineActive}
        onCheckedChange={(v) => setMineFilter(v ? 'true' : 'false')}
      />
      {/* These two also here: a phone has no Add filter. */}
      <AssigneeFacet
        search={new URLSearchParams(searchParams)}
        onChange={replaceUrlSearch}
        people={shownAssignees}
      />
      <FacetToggle
        label={t('findings.filter.field.via', 'AI took part')}
        checked={searchParams.get('via') === 'any'}
        onCheckedChange={(v) =>
          replaceUrlSearch(withFilter(searchParams, VIA_FIELD, 'eq', v ? ['any'] : []))
        }
      />
      <FacetSection title={turnTitle} selectedCount={turnFilter.length}>
        {FINDING_TURNS.map((v) => (
          <FacetOption
            key={v}
            label={t(`findings.filter.value.turn.${v}`)}
            checked={turnFilter.includes(v)}
            onCheckedChange={() => setTurnParam(toggleIn(turnFilter, v))}
          />
        ))}
      </FacetSection>
      <FacetSection
        title={t('findings.facet.severity', 'Severity')}
        selectedCount={severities.length}
      >
        {SEVERITY_LEVELS.map((v) => (
          <FacetOption
            key={v}
            label={severityLabel(v)}
            checked={severities.includes(v)}
            onCheckedChange={() => setSeverities(toggleIn(severities, v))}
            adornment={
              <span className={cn('size-2 shrink-0 rounded-full', SEVERITY_DOT_COLORS[v])} />
            }
          />
        ))}
      </FacetSection>
      <FacetToggle
        label={t('findings.hideInformational', 'Hide informational')}
        description={t(
          'findings.hideInformational.hint',
          'Leave out info findings. The work views hide them by default; change it under Account, Preferences.'
        )}
        checked={hideInfo}
        onCheckedChange={setHideInfo}
      />
      <FacetSection
        title={t('findings.facet.priority', 'Priority')}
        selectedCount={priorityClasses.length + (kevActive ? 1 : 0) + (reachableActive ? 1 : 0)}
      >
        {PRIORITY_OPTIONS.map((o) => (
          <FacetOption
            key={o.value}
            label={
              <>
                {o.value}
                <span className="block text-xs font-normal text-muted-foreground">
                  {t(`findings.priority.hint.${o.value}`, o.hint)}
                </span>
              </>
            }
            checked={priorityClasses.includes(o.value)}
            onCheckedChange={() => setPriorityParam(toggleIn(priorityClasses, o.value))}
          />
        ))}
        <FacetGroupLabel>{t('findings.facet.threatSignals', 'Threat signals')}</FacetGroupLabel>
        <FacetOption
          label={t('findings.facet.kev', 'In CISA KEV')}
          checked={kevActive}
          onCheckedChange={(v) => setKevFilter(v ? 'true' : 'false')}
        />
        <FacetOption
          label={t('findings.facet.reachable', 'Reachable')}
          checked={reachableActive}
          onCheckedChange={(v) => setReachableFilter(v ? 'true' : 'false')}
        />
      </FacetSection>
      <FacetSection title={t('findings.facet.status', 'Status')} selectedCount={statuses.length}>
        {STATUS_GROUPS.map((g) => (
          <div key={g.key}>
            <FacetGroupLabel
              onSelectAll={() => setStatusParam(Array.from(new Set([...statuses, ...g.values])))}
            >
              {t(`findings.statusCategory.${g.key}`, g.label)}
            </FacetGroupLabel>
            {g.values.map((v) => (
              <FacetOption
                key={v}
                label={statusLabel(v)}
                checked={statuses.includes(v)}
                onCheckedChange={() => setStatusParam(toggleIn(statuses, v))}
              />
            ))}
          </div>
        ))}
      </FacetSection>
      <FacetSection
        title={t('findings.facet.sla', 'SLA')}
        selectedCount={slaFilter.length}
        defaultOpen={false}
      >
        {SLA_OPTIONS.map((v) => (
          <FacetOption
            key={v}
            label={t(`findings.sla.${v}`, SLA_STATUS_LABELS[v])}
            checked={slaFilter.includes(v)}
            onCheckedChange={() => toggleSla(v)}
          />
        ))}
      </FacetSection>
      <FacetSection
        title={t('findings.facet.branch', 'Branch')}
        selectedCount={branchOnlyActive ? 1 : 0}
        defaultOpen={branchOnlyActive}
      >
        <FacetOption
          label={t('findings.facet.featureBranchOnly', 'Only on a feature branch')}
          checked={branchOnlyActive}
          onCheckedChange={(v) => setBranchOnlyFilter(v ? 'true' : 'false')}
        />
      </FacetSection>
      <FacetSection
        title={t('findings.facet.source', 'Source')}
        selectedCount={sourceFilter.length}
        defaultOpen={false}
        onOpenChange={(open) => open && setSourcesWanted(true)}
      >
        {sourceGroups.length === 0 ? (
          <p className="py-1 text-xs text-muted-foreground">
            {t('findings.facet.noSources', 'No sources yet.')}
          </p>
        ) : (
          sourceGroups.map((g) => (
            <div key={g.code}>
              <FacetGroupLabel
                onSelectAll={() =>
                  setSourceFilter(Array.from(new Set([...sourceFilter, ...g.codes])))
                }
              >
                {g.label}
              </FacetGroupLabel>
              {g.options.map((o) => (
                <FacetOption
                  key={o.value}
                  label={o.label}
                  checked={sourceFilter.includes(o.value)}
                  onCheckedChange={() => toggleSource(o.value)}
                />
              ))}
            </div>
          ))
        )}
      </FacetSection>
    </FacetPanel>
  )

  // The grouped views do not load the flat page; the tab count is the same number.
  const total = findingsResponse?.total ?? 0
  // The server stopped counting: more match than `total` says ("10,000+").
  const totalCapped = findingsResponse?.total_capped === true
  // The pager offers only pages the server answers (beyond that: narrow the filter).
  const reachable = reachableRows(total)
  // A list that shows informational findings says how many of its rows they are.
  const informationalInList = useCappedFindingsCount(
    { ...listFilters, informational: true },
    urlSettled &&
      !groupBy &&
      !verifyView &&
      !listForbidden &&
      !hideInfo &&
      apiFilters.informational === undefined &&
      total > 0
  )
  const totalLabel = findingsCountLabel(
    t,
    { total, capped: totalCapped },
    apiFilters.informational === undefined && !hideInfo ? informationalInList : undefined
  )

  // Dismiss acts on the checked rows, or on every finding the filter selects
  // (with the count the user saw; the server refuses a changed one).
  const openDismiss = () => {
    if (!bulkSelection) return
    if (bulkSelection.kind === 'ids') {
      if (selectedFindingIds.length === 0) return
      setDismissSelection({ kind: 'ids', ids: selectedFindingIds })
    } else {
      if (!matchingFilter) return
      setDismissSelection({ kind: 'filter', filter: matchingFilter, total: bulkSelection.total })
    }
    setDismissOpen(true)
  }
  // `D` opens Dismiss for the selection; the handler is installed once.
  const openDismissRef = useRef(openDismiss)
  const canDismissRef = useRef(false)
  useEffect(() => {
    openDismissRef.current = openDismiss
    canDismissRef.current = canBulkDismiss && selectedTotal > 0 && !dismissOpen
  })
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'd' || e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return
      const el = e.target as HTMLElement | null
      if (
        el?.closest?.(
          'input, textarea, select, [contenteditable="true"], [role="combobox"], [role="listbox"], [role="menu"], [role="dialog"], [role="alertdialog"]'
        )
      )
        return
      if (!canDismissRef.current) return
      e.preventDefault()
      openDismissRef.current()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  // The bulk bar: Dismiss and Set status (and Assign to) as direct actions,
  // the rest under More. Each is shown only with its permission (the API
  // checks again).
  const bulkActions = (
    <>
      {canBulkDismiss && (
        <Button
          variant="ghost"
          size="sm"
          onClick={openDismiss}
          disabled={bulkBusy}
          aria-keyshortcuts="d"
          title={t('findings.bulkDismiss.barHint', 'Dismiss: false positive or accepted risk (D)')}
          data-testid="bulk-dismiss"
        >
          <CircleSlash className="h-4 w-4" aria-hidden />
          {t('findings.bulkDismiss.action', 'Dismiss')}
        </Button>
      )}
      {canBulkAssign && (
        <AssigneeSelect
          variant="ghost"
          placeholder={t('findings.bulk.assignTo', 'Assign to…')}
          disabled={bulkBusy}
          // Only people who can take every selected finding; while the list
          // is unknown the picker falls back to the plain member list and the
          // server refuses per finding.
          members={bulkAssignable.members}
          membersLoading={bulkAssignable.isLoading}
          onChange={(user) => {
            if (user) setBulkPending({ kind: 'assign', user })
          }}
        />
      )}
      {canBulkStatus && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button iconOnlyBelow="sm" variant="ghost" size="sm" disabled={bulkBusy}>
              {bulkBusy ? (
                <Loader2 className="h-4 w-4 animate-spin sm:me-2" />
              ) : (
                <Flag className="h-4 w-4 sm:me-2" />
              )}
              {/* Icon only on a phone, so the bar keeps More and X on screen. */}
              <span className="sr-only sm:not-sr-only">
                {t('findings.bulk.setStatus', 'Set status')}
              </span>
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent side="top" align="center">
            <DropdownMenuItem
              onClick={() => setBulkPending({ kind: 'status', status: 'confirmed' })}
            >
              {t('findings.status.confirmed', 'Confirmed')}
            </DropdownMenuItem>
            <DropdownMenuItem
              onClick={() => setBulkPending({ kind: 'status', status: 'in_progress' })}
            >
              {t('findings.status.in_progress', 'In progress')}
            </DropdownMenuItem>
            {/* Resolving needs findings:verify; the API refuses it otherwise. */}
            {hasPermission(Permission.FindingsVerify) && (
              <DropdownMenuItem onSelect={() => setBulkResolveOpen(true)}>
                {t('findings.status.resolved', 'Resolved')}
              </DropdownMenuItem>
            )}
            {/* false_positive requires the per-finding approval flow, so it is
                intentionally not offered as a bulk action. */}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </>
  )
  // Adding to remediation works on rows: by filter it is not offered (disabled
  // with the reason).
  const bulkMoreItems: ActionMenuEntry[] = [
    ...(canGiveToAI
      ? [
          {
            id: 'give-to-ai',
            label: t('aiWork.start.action', 'Give to AI'),
            icon: Sparkles, // decoration-ok: the AI icon
            onSelect: () => {
              if (byFilter && matchingFilter)
                setAISelection({ kind: 'filter', filter: matchingFilter, total: selectedTotal })
              else if (!byFilter) setAISelection({ kind: 'ids', ids: selectedFindingIds })
            },
          },
        ]
      : []),
    ...(canBulkRemediate
      ? [
          {
            id: 'remediate',
            label: t('remediationClaim.menu.bulk'),
            icon: Wrench,
            onSelect: () => openRemediationFor(selectedFindings),
            disabledReason: byFilter
              ? t(
                  'findings.bulk.remediationRowsOnly',
                  'Works on checked rows: pick the findings on this page'
                )
              : undefined,
          },
        ]
      : []),
  ]
  const bulkMore = bulkMoreItems.length > 0 ? bulkMoreItems : undefined
  // No bulk action for this user: no checkbox column either (`bulk` omitted).
  const findingsBulk: DataTableBulk<Finding> | undefined = canSelect
    ? {
        rowLabel: (f) => toDisplayText(f.title, 80),
        checkboxLabel: (f) =>
          t('findings.list.selectRow', 'Select finding {title}', {
            title: toDisplayText(f.title, 80),
          }),
        noun: (count) => t('findings.bulk.selectedNoun', 'findings selected', { count }),
        onSelectionChange: setBulkSelection,
        // A capped total means more than the limit match: the bar then says to narrow.
        matching:
          matchingFilter && total > 0
            ? { total: totalCapped ? total + 1 : total, max: BULK_BY_FILTER_MAX }
            : undefined,
        actions: bulkActions,
        more: bulkMore,
      }
    : undefined
  // What differs from the open view: the unsaved-changes dot and its menu,
  // and the title row's Modified.
  const changeList = useMemo(
    () =>
      openView
        ? viewChanges({
            view: openView,
            search: searchParams,
            viewFilters: viewFilters(openView.filter, filterContract).filters,
            baselineColumns,
            columns: shownColumns,
            density: urlDensity,
            queryText: !!fromViewId,
          })
        : undefined,
    [openView, searchParams, filterContract, baselineColumns, shownColumns, urlDensity, fromViewId]
  )
  // The view this list is: the open saved view, the built-in quick view the
  // URL is exactly, or the view the URL was derived from (then it is shown
  // as changed). The title is always a real view's name.
  const activeQuickView = knownQuickViews(quickViewData?.views).find((v) =>
    quickViewIsActive(searchParams, v, includeInformational)
  )
  const baseView = useMemo(
    () =>
      deriveBaseView({
        search: searchParams,
        views: knownQuickViews(quickViewData?.views),
        includeInformational,
        savedView: !!openView,
        savedViewChanged: (changeList?.length ?? 0) > 0,
      }),
    [searchParams, quickViewData, includeInformational, openView, changeList]
  )
  // A view that is still loading (the saved view, or the built-in views the
  // URL is read against) has no name yet: nothing is shown rather than
  // another view's name.
  // After a failed read there is no name to wait for: a retry reports loading
  // again, and the title must not go back to "Loading…".
  const viewPending = baseViewId
    ? !openView && savedViewsLoading && !savedViewsError
    : !quickViewData && !!quickViewsLoading && !quickViewsError
  const builtInLabelKey =
    viewPending || baseView.kind === 'saved'
      ? undefined
      : baseView.kind === 'quick'
        ? quickViewLabelKey(baseView.view.key)
        : 'findings.view.all'
  const viewTitle = viewPending
    ? ''
    : baseView.kind === 'saved'
      ? (openView?.name ?? '')
      : baseView.kind === 'quick'
        ? t(
            quickViewLabelKey(baseView.view.key),
            QUICK_VIEW_LABELS[baseView.view.key as QuickViewKey]
          )
        : t('findings.view.all', 'All findings')
  const viewModified = !viewPending && baseView.modified
  const resetToBaseView = () => {
    if (baseView.kind === 'saved') openSavedView(openView ?? null)
    else replaceUrlSearch(baseViewSearch(baseView, searchParams, includeInformational))
  }
  // The save dialog and the update of the open view belong to the Views menu.
  const [savedViewsActions, setSavedViewsActions] = useState<SavedViewsActions | null>(null)
  const openSaveView = () => savedViewsActions?.openSave()
  const saveViewChanges = () => void savedViewsActions?.saveChanges()
  // Only its owner updates a saved view; anyone may save a new one.
  const canUpdateView = baseView.kind === 'saved' && !!openView?.is_owner
  const saveViewLabel = t('common.listView.save', 'Save view')
  const saveChangesLabel = t('confirm.savedView.saveChanges', 'Save changes')
  const saveAsNewLabel = t('confirm.savedView.saveAsNew', 'Save as new view…')
  const awaitingVerification = findingStats?.awaiting_verification ?? 0
  // The finding page's list context (breadcrumb with this view, prev/next):
  // the query and the ids of the page shown, kept in the tab.
  const contextLabel = openView?.name ?? viewTitle
  const contextLabelKey = openView ? undefined : builtInLabelKey
  useEffect(() => {
    if (!findingsResponse?.data?.length) return
    const perPage = findingsResponse.per_page || pagination.pageSize
    writeListContext({
      query: listQuery(buildFindingsEndpoint(apiFilters)),
      label: contextLabel,
      labelKey: contextLabelKey,
      returnPath: `${window.location.pathname}${window.location.search}`,
      ids: findingsResponse.data.map((f) => f.id),
      offset: Math.max(0, ((findingsResponse.page || 1) - 1) * perPage),
      perPage,
      total: findingsResponse.total ?? findingsResponse.data.length,
      totalCapped: findingsResponse.total_capped === true,
    })
  }, [findingsResponse, apiFilters, contextLabel, contextLabelKey, pagination.pageSize])
  // Phone cards have no header checkbox: "Select" starts the list's More.
  const isPhone = useIsMobile()
  const phoneSelect = usePhoneSelectMode(isPhone && !!findingsBulk)

  // Triage: the findings still to be decided (status new), in triage mode
  // (/findings/triage, research/234 §5.2). The session remembers this list,
  // so Exit comes back to it with its filters. With nothing to triage the
  // button opens the Needs triage view instead.
  const needsTriageView = knownQuickViews(quickViewData?.views).find(
    (v) => v.key === 'needs_triage'
  )
  const triageCount = needsTriageView?.count
  // A count that did not come in time is unknown, not zero.
  const triageKnown = triageCount !== undefined
  const triageParams = needsTriageView?.params ?? 'status=new'
  const openTriage = () => {
    if (!quickViewData || triageCount === 0) {
      pushUrlSearch(new URLSearchParams(quickViewHref(triageParams).split('?')[1]))
      return
    }
    startTriageSession(
      triageParams,
      `${window.location.pathname}${window.location.search}`,
      'needs_triage'
    )
    router.push(triageHref(triageParams))
  }
  // The key handler is installed once and calls the latest openTriage.
  const openTriageRef = useRef(openTriage)
  const canTriageRef = useRef(canTriageFindings)
  useEffect(() => {
    openTriageRef.current = openTriage
    canTriageRef.current = canTriageFindings && !listForbidden
  })
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 't' || e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return
      const el = e.target as HTMLElement | null
      if (
        el?.closest?.(
          'input, textarea, select, [contenteditable="true"], [role="combobox"], [role="listbox"], [role="menu"], [role="dialog"], [role="alertdialog"]'
        )
      )
        return
      if (!canTriageRef.current) return
      e.preventDefault()
      openTriageRef.current()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])
  // A practice with nothing at all is its own first run, not a view filtered
  // to zero: its total in every state (the scope-only stats with the practice
  // condition) is asked for only when the list came back empty with nothing
  // else narrowing it, so typing or filtering sends no request for it, and
  // only when the page has not already seen that practice hold findings in
  // this scope (rows, or its count in the practice switch), so switching to
  // an empty state lens sends none either.
  const listUnnarrowed = activeCount === 0 && searchQuery.trim() === '' && !hasContextScope
  const practiceScopeKey = JSON.stringify(overviewStatsFilters)
  const [practicesWithFindings, setPracticesWithFindings] = useState<{
    scope: string
    practices: ReadonlySet<PracticeView>
  }>({ scope: '', practices: new Set() })
  const practiceSeen =
    practicesWithFindings.scope === practiceScopeKey &&
    practicesWithFindings.practices.has(practiceView)
  const practiceHoldsNow = practiceKnownToHoldFindings(practiceView, {
    listTotal: findingsResponse?.total,
    counts: practiceCounts,
  })
  useEffect(() => {
    if (!practiceHoldsNow) return
    setPracticesWithFindings((prev) => {
      if (prev.scope === practiceScopeKey && prev.practices.has(practiceView)) return prev
      const practices = new Set(prev.scope === practiceScopeKey ? prev.practices : [])
      practices.add(practiceView)
      return { scope: practiceScopeKey, practices }
    })
  }, [practiceHoldsNow, practiceScopeKey, practiceView])
  const practiceStatsFilters = useMemo(
    (): FindingStatsFilters => ({ ...overviewStatsFilters, ...practiceViewParams(practiceView) }),
    [overviewStatsFilters, practiceView]
  )
  const { data: practiceStats } = useFindingStatsApi(practiceStatsFilters, {
    enabled:
      urlSettled &&
      !fqParam &&
      practiceView !== 'all' &&
      listUnnarrowed &&
      !practiceSeen &&
      !practiceHoldsNow &&
      (findingStats?.by_state?.all ?? 0) > 0 &&
      !!findingsResponse &&
      (findingsResponse.total ?? 0) === 0,
  })
  // Compliance shows its benchmarks above the list (ComplianceBenchmarksGate).
  const showBenchmarks = !verifyView && practiceView === 'compliance'
  // Which kind of empty this is: from the organization's total (scope-only
  // stats), the practice's total, the filters the person set, the search, and
  // a refused read.
  // Only asked when the list is empty with nothing narrowing it.
  const dataReach = useDataReach(listUnnarrowed && (findingsResponse?.total ?? 1) === 0)
  // A person in no team has nothing shared with them: the page offers no way
  // to add or triage findings they cannot see (the empty state says why).
  const noTeam = dataReach === 'no_team'
  useEffect(() => {
    if (noTeam) canTriageRef.current = false
  })
  const emptyKind = findingsEmptyKind({
    orgTotal: statsFailed ? undefined : findingStats?.by_state?.all,
    practiceTotal: practiceView === 'all' ? undefined : practiceStats?.by_state?.all,
    filterCount: activeCount,
    hasSearch: searchQuery.trim() !== '',
    hasContextScope,
    forbidden: listForbidden,
  })
  // First run and a refused read show the state alone: no title row, toolbar
  // or chips (there is nothing to search, filter, count or arrange).
  const listFirstRun =
    emptyKind === 'nothing' &&
    !error &&
    !!findingsResponse &&
    !countUnknown &&
    findingsResponse.total === 0 &&
    findings.length === 0
  const listBare = listForbidden || listFirstRun
  // Findings of the viewed state that the filters and search hide.
  const hiddenByFilters = findingStats?.by_state?.[lens]
  const denialText = describePermissionDenied(errorDetails(error)) ?? undefined

  // The facet panel's trigger, joined to the search by the shared toolbar.
  const filterToggle = {
    open: filtersOpen,
    onToggle: () => setFiltersOpen((o) => !o),
    onOpenSheet: () => setFilterSheetOpen(true),
    activeCount,
    controlsId: 'finding-filters',
    // One filter entry per width: Add filter from 768 (its last row opens
    // the panel or the sheet), this button joined to the search on a phone.
    sheetOnly: true,
  }

  // Query mode of the search field: the whole filter as query text, the
  // State lens and the Practice switch included as the list applies them
  // (filter-query-mode.tsx), so the round trip never changes the list.
  const textScope = useMemo(
    () => ({
      ...(!savedId || rawLens ? { state: lens } : {}),
      ...(!savedId || rawPractice ? practiceViewParams(practiceView) : {}),
    }),
    [savedId, rawLens, lens, rawPractice, practiceView]
  )
  const queryMode = useListQueryMode({
    entity: 'findings',
    active: queryModeIn(searchParams),
    onActiveChange: (on) =>
      replaceUrlSearch(withQueryMode(new URLSearchParams(window.location.search), on)),
    fq: fqParam,
    params: filterParams(searchParams, FILTER_BAR_SKIP_PARAMS, textScope),
    // The open view's own conditions lead the text (printed by the server).
    base: savedId ? (openView?.filter ?? null) : null,
    onApply: (r, on) =>
      replaceUrlSearch(withQueryMode(applyTextFilter(searchParams, FILTER_BAR_SKIP_PARAMS, r), on)),
    resultCount: findingsLoading ? null : total,
    resultCountCapped: totalCapped,
    recentScope: 'findings',
    testId: 'findings-query-editor',
  })

  const search = {
    value: searchQuery,
    onChange: setSearchQuery,
    placeholder: t('findings.toolbar.searchPlaceholder', 'Search title, CVE, rule or location…'),
    label: t('findings.toolbar.searchLabel', 'Search findings'),
    query: queryMode.query,
  }

  const groupBySelect = (
    <ToolbarSelect
      icon={Layers}
      label={t('findings.toolbar.groupBy', 'Group by')}
      value={groupBy ?? 'none'}
      options={[
        { value: 'none', label: t('findings.toolbar.groupNone', 'No grouping') },
        ...GROUP_BY_DIMENSIONS.map((d) => ({
          value: d,
          label: t(GROUP_BY_LABEL_KEYS[d], GROUP_BY_LABELS[d]),
        })),
      ]}
      onValueChange={(v) => {
        setViewParam('')
        setGroupParam(v === 'none' ? '' : v)
      }}
      iconOnlyBelow="@5xl/toolbar"
      data-testid="findings-group-by"
    />
  )

  const refreshButton = (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          variant="outline"
          size="icon"

          onClick={handleRefresh}
          disabled={statsLoading || findingsLoading}
          aria-label={t('findings.toolbar.refresh', 'Refresh')}
        >
          <RefreshCw
            className={cn('h-4 w-4', (statsLoading || findingsLoading) && 'animate-spin')}
          />
        </Button>
      </TooltipTrigger>
      <TooltipContent>{t('findings.toolbar.refresh', 'Refresh')}</TooltipContent>
    </Tooltip>
  )

  const exportMenu = canExport ? (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" size="sm" disabled={exporting}>
          {exporting ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          ) : (
            <Download className="h-4 w-4" aria-hidden />
          )}
          {t('findings.toolbar.export', 'Export')}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent>
        <DropdownMenuItem disabled={exporting} onClick={() => void handleExport('csv')}>
          {t('findings.toolbar.exportCsv', 'Export as CSV')}
        </DropdownMenuItem>
        <DropdownMenuItem disabled={exporting} onClick={() => void handleExport('csv', true)}>
          {t('findings.toolbar.exportCsvRaw', 'Export as CSV (raw column names)')}
        </DropdownMenuItem>
        <DropdownMenuItem disabled={exporting} onClick={() => void handleExport('ndjson')}>
          {t('findings.toolbar.exportJson', 'Export as JSON')}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  ) : null

  const taskFromFiltersButton = canQueryTask ? (
    <Tooltip>
      <TooltipTrigger asChild>
        {/* Its icon alone on a row under 56rem (its name stays for assistive
            technology and in the tooltip): beside a changed view's Modified
            mark and Save view menu, the label cut the view's name to
            "Đang hoạt …" at 1024 px vi. Decided by the row's width, so the
            row's end never moves when the view changes. */}
        <Button
          variant="outline"
          size="sm"
          className="aspect-square @4xl/actions:aspect-auto"
          onClick={() => void openTaskFromFilters()}
        >
          <SquareCode className="h-4 w-4 @4xl/actions:me-2" aria-hidden />
          <span className="sr-only @4xl/actions:not-sr-only">
            {t('remediationQuery.findings.fromFiltersShort')}
          </span>
        </Button>
      </TooltipTrigger>
      <TooltipContent>{t('remediationQuery.findings.fromFilters')}</TooltipContent>
    </Tooltip>
  ) : null

  // The list's More, beside Refresh. On a phone it starts with "Select" (the
  // cards have no header checkbox), in a group of its own. Narrow, the page
  // actions fold into it so the row keeps one line; wide, they are buttons
  // beside it. "Copy link" copies this list as it is shown (filters, sort,
  // view, mode: all in the address) with the organization, at every width.
  const exportingReason = t('findings.toolbar.exporting', 'An export is running')
  const copyListLink = () =>
    void copyToClipboard(
      shareableLink(`${window.location.pathname}${window.location.search}`)
    ).then((ok) =>
      ok
        ? toast.success(t('findings.toast.linkCopied', 'Link copied to clipboard'))
        : toast.error(t('findings.toast.copyFailed', 'Could not copy to the clipboard'))
    )
  const listActionItems: ActionMenuEntry[] = [
    ...(canQueryTask
      ? [
          {
            id: 'task-from-filters',
            label: t('remediationQuery.findings.fromFiltersShort'),
            onSelect: () => void openTaskFromFilters(),
          },
        ]
      : []),
    ...(canExport
      ? [
          {
            id: 'export-csv',
            label: t('findings.toolbar.exportCsv', 'Export as CSV'),
            onSelect: () => void handleExport('csv'),
            disabledReason: exporting ? exportingReason : undefined,
          },
          {
            id: 'export-csv-raw',
            label: t('findings.toolbar.exportCsvRaw', 'Export as CSV (raw column names)'),
            onSelect: () => void handleExport('csv', true),
            disabledReason: exporting ? exportingReason : undefined,
          },
          {
            id: 'export-json',
            label: t('findings.toolbar.exportJson', 'Export as JSON'),
            onSelect: () => void handleExport('ndjson'),
            disabledReason: exporting ? exportingReason : undefined,
          },
        ]
      : []),
  ]
  // The title row's actions are buttons from a 42rem row (the `@2xl/actions`
  // container query): read the same width here to place Copy link.
  const [actionsWide, actionsRowRef] = useWideRow(672)
  const copyLinkItem: ActionMenuEntry = {
    id: 'copy-link',
    label: t('findings.toolbar.copyLink', 'Copy link'),
    onSelect: copyListLink,
  }
  const listMoreMenu = (items: ActionMenuEntry[]) => (
    <ActionMenu
      title={viewTitle}
      label={t('common.actionMenu.label', 'Actions for {name}', { name: viewTitle })}
      items={items}
      trigger={
        <Button
          variant="outline"
          size="icon"
          aria-label={t('findings.toolbar.moreActions', 'More actions')}
        >
          <MoreHorizontal className="h-4 w-4" aria-hidden />
        </Button>
      }
    />
  )
  // One overflow menu per page, never one of a single item. Wide, the title
  // row's actions are buttons and it has no More: Copy link goes to the page
  // header's More, under "This view". Narrow (and a phone), Export and Task
  // fold into the title row's More, and Copy link joins them there (never in
  // two places). A lone page item at that width joins it too (see below).
  const headerPageItems: ActionMenuEntry[] = [
    ...(canImport
      ? [
          {
            id: 'import',
            group: t('findings.header.create', 'Create'),
            label: t('findings.header.importResults', 'Import results'),
            icon: FileUp,
            onSelect: () => setImportDialogOpen(true),
          },
        ]
      : []),
    {
      id: 'approvals',
      label: t('findings.header.approvals', 'Approvals'),
      icon: ClipboardList,
      href: '/findings/approvals',
    },
  ]
  const mergeHeader = !actionsWide && headerPageItems.length === 1
  // A changed view's Save view and Reset fold in here on a narrow row; the
  // Modified lozenge stays in the row.
  const viewChangedItems: ActionMenuEntry[] = viewModified
    ? [
        ...(canUpdateView
          ? [{ id: 'view-save-changes', label: saveChangesLabel, onSelect: saveViewChanges }]
          : []),
        {
          id: 'view-save',
          label: canUpdateView ? saveAsNewLabel : saveViewLabel,
          onSelect: openSaveView,
        },
        {
          id: 'view-reset',
          label: t('common.listView.reset', 'Reset'),
          onSelect: resetToBaseView,
        },
      ]
    : []
  const narrowMoreMenu = listMoreMenu([
    ...viewChangedItems,
    ...(phoneSelect.item ? [phoneSelect.item] : []),
    ...listActionItems,
    copyLinkItem,
    ...(mergeHeader
      ? headerPageItems.map((i) => ({ ...i, icon: undefined, group: undefined, section: 'page' }))
      : []),
  ])
  const headerMoreItems: ActionMenuEntry[] = mergeHeader
    ? []
    : [
        ...headerPageItems,
        ...(actionsWide
          ? [{ ...copyLinkItem, group: t('findings.header.thisView', 'This view') }]
          : []),
      ]

  // Filters that arrive from elsewhere (an asset, a scan run, a CVE or rule
  // group) are context, not facets: always shown, in their own row under the
  // toolbar (never inside it, where a chip made the toolbar row taller and
  // moved its end controls). They come from the URL, so the row is there from
  // the first frame. Each chip removes only its own parameter.
  const removeContextParam = (param: string) =>
    replaceUrlSearch(removeFilterParam(new URLSearchParams(window.location.search), param))
  const contextChips = hasContextScope ? (
    <FindingContextChips {...contextFilterValues} onRemove={removeContextParam} />
  ) : undefined

  // The toolbar row after the search: the two fixed scopes (Practice, State),
  // then Add filter. In Query mode the text owns them, so they step aside.
  const baseChipProps = {
    practice: practiceView,
    practiceCounts,
    practiceFromView: !!savedId && !rawPractice,
    onPracticeChange: setPracticeParam,
    lens,
    lensFromView: !!savedId && !rawLens,
    onLensChange: setLensParam,
  }
  // Add filter first, right after the search field: it never changes size, so
  // the value chips after it never move it (from 768; a phone's one filter
  // entry is the Filters button joined to the field).
  // Kept in Query mode (dimmed and inert in the toolbar), so the switch
  // moves nothing.
  const toolbarStart = (
    <>
      <AddFilterPopover
        contract={loadedContract}
        contractLoading={contractLoading}
        contractFailed={!!contractError}
        canReadAssets={hasPermission(Permission.AssetsRead)}
        lockedFields={viewFields(savedId ? openView?.filter : undefined)}
        onOpenChange={setPickerOpen}
        onApply={(field, op, values) =>
          replaceUrlSearch(withFilter(searchParams, field, op, values))
        }
        onOpenPanel={() =>
          openFilterPanel(
            () => setFiltersOpen(true),
            () => setFilterSheetOpen(true)
          )
        }
      />
      {urlSettled && <FindingsBaseChips {...baseChipProps} />}
    </>
  )

  // How many the list leaves out: the same request, out of scope only.
  const outOfScopeHidden = useOutOfScopeFindings(
    apiFilters,
    urlSettled && scopeView === 'exclude' && !listForbidden
  )

  const handleScopeApplied = useCallback(() => void mutateFindings(), [mutateFindings])

  const filterBar = (
    <FilterBar
      search={searchParams}
      contract={filterContract}
      skip={FILTER_BAR_SKIP_PARAMS}
      viewFilter={savedId ? openView?.filter : undefined}
      leading={
        <>
          {contextChips}
          <InformationalChip
            filters={apiFilters}
            hidden={hideInfo}
            shownForView={informationalShownForView}
            knownCount={
              // Wait for the quick views: on a quick view they carry the count,
              // so the default load sends no extra request.
              !quickViewData
                ? null
                : debouncedSearch.trim()
                  ? undefined
                  : activeQuickView?.informational_hidden
            }
            only={informationalOnly}
            onShowAll={showEveryFinding}
            // A severity pick decides what is shown: nothing to say or to hide then.
            inList={severities.length === 0 ? informationalInList : undefined}
            onChange={setHideInfo}
          />
          <ScopeChangeChip onApplied={handleScopeApplied} />
          <OutOfScopeChip
            view={scopeView}
            hiddenCount={outOfScopeHidden.count}
            hiddenCapped={outOfScopeHidden.capped}
            reasons={outOfScopeHidden.reasons}
            onChange={(view) =>
              replaceUrlSearch(withOutOfScope(new URLSearchParams(window.location.search), view))
            }
          />
        </>
      }
      onSearchChange={replaceUrlSearch}
      queryActive={queryMode.active}
      onOpenQuery={() => queryMode.setActive(true)}
      edit={{
        contract: loadedContract,
        contractFailed: !!contractError,
        onOpenChange: setChipEditorOpen,
      }}
    />
  )

  // Second row (the table toolbar): which rows and how they show. Group sits
  // beside the search they work with; the table's own View menu
  // ends the row.
  const toolbarEnd = groupBySelect

  // The list's name is the button that changes the view. Requests waiting for
  // approval are a page of their own with its own row in the menu, so they are
  // no view of this list. A view keeps the practice picked on the page.
  const pickerViews = knownQuickViews(quickViewData?.views)
    .filter((v) => v.key !== 'pending_approval')
    .map((v) => {
      const href = quickViewHref(v.params, includeInformational)
      return {
        key: v.key,
        label: t(quickViewLabelKey(v.key), QUICK_VIEW_LABELS[v.key as QuickViewKey]),
        href: rawPractice ? `${href}&practice=${encodeURIComponent(rawPractice)}` : href,
        count: pickerCounts?.views.find((c) => c.key === v.key)?.count,
        danger: quickViewIsDanger(v.key),
        current: baseView.kind === 'quick' && baseView.view.key === v.key,
      }
    })
  const viewPicker = (
    <SavedViewsMenu
      page="findings"
      picker={{
        title: viewTitle,
        label: t('findings.quickView.nav', 'Findings views'),
        views: pickerViews,
        onWanted: () => setPickerWanted(true),
      }}
      actionsRef={setSavedViewsActions}
      activeId={baseViewId}
      changes={changeList}
      // A filter the flat params cannot say (`fq`) is saved as its checked
      // document; otherwise the URL's own params are (the menu's default).
      resolveFilter={
        fqParam
          ? async () => ({
              filter: await advancedFindingsDocument(buildFindingsEndpoint(apiFilters)),
            })
          : undefined
      }
      groupBy={groupParam}
      columns={columnsToSave(shownColumns)}
      density={urlDensity ?? viewDensity}
      pageParams={modePageParams(queryMode.active)}
      onDiscard={() => openSavedView(openView ?? null)}
      onSelect={openSavedView}
    />
  )

  // First row: which view this is and how many findings it holds, then the
  // page actions. It never wraps: below 42rem of list width the actions fold
  // into "More actions". DOM order = visual order = tab order: view,
  // verification queue, refresh, export, task.
  const primaryRow = (
    <ListTitleRow
      ref={actionsRowRef}
      data-testid="findings-toolbar-primary"
      titleTestId="findings-view-title"
      className="@container/actions"
      // While the view's name loads the button says "Loading…" (never another
      // view's name): the row keeps its height and its end controls.
      title={viewPicker}
      count={
        !groupBy && (
          <ListCount
            total={total}
            capped={totalCapped}
            // A failed load shows no count (the alert below says what failed).
            loading={(findingsLoading && !findingsResponse) || listLoadFailed}
            failed={countUnknown}
            onRetry={() => void mutateFindings()}
            label={totalLabel}
          />
        )
      }
      start={
        <>
          <ListViewChanged
            changed={viewModified}
            summary={changeList?.length ? summarizeChanges(changeList, t) : undefined}
            // On a row under 42rem the two buttons are in the row's More.
            actionsClassName="hidden @2xl/actions:flex"
            onSave={openSaveView}
            onSaveChanges={canUpdateView ? saveViewChanges : undefined}
            onReset={resetToBaseView}
          />
          {awaitingVerification > 0 && hasPermission(Permission.FindingsVerify) && (
            <Button
              variant="outline"
              size="sm"
              className="shrink-0"
              onClick={() => setViewParam('verify')}
            >
              {/* A short label on a narrow row, so the view title keeps its room
                  (at phone width the long one squeezed the title to nothing). */}
              <span className="@md/actions:hidden">
                {t('findings.view.awaitingVerificationShort', 'To verify')}
              </span>
              <span className="hidden @md/actions:inline">
                {t('findings.view.awaitingVerification', 'Awaiting verification')}
              </span>
              <span className="ms-2 tabular-nums text-muted-foreground">
                {formatNumber(awaitingVerification)}
              </span>
            </Button>
          )}
        </>
      }
    >
      {groupBy === 'owner_id' && hasUnassignedGroup && (
        // Off, with the reason, for a person who may not assign findings: the
        // confirm must not be offered and then refused.
        <GatedButton
          allowed={canAssignOne}
          reason={
            describePermissionDenied({ missing_permissions: [Permission.FindingsAssign] }, t) ??
            t('errors.FORBIDDEN', 'You do not have permission to do this.')
          }
          variant="outline"
          size="sm"
          onClick={() => setAutoAssignOpen(true)}
        >
          <UserPlus className="h-4 w-4 @2xl/actions:me-2" />
          <span className="sr-only @2xl/actions:not-sr-only">
            {t('findings.toolbar.assignOwners', 'Assign to asset owners')}
          </span>
        </GatedButton>
      )}
      {refreshButton}
      {/* Export and the task act on the filter, grouped or not: they stay. */}
      <div className="hidden items-center gap-2 @2xl/actions:flex">
        {exportMenu}
        {taskFromFiltersButton}
      </div>
      <div className="@2xl/actions:hidden">{narrowMoreMenu}</div>
    </ListTitleRow>
  )

  // Phone layout of a finding row (list and grouped views alike): a card with
  // the row's checkbox and menu.
  const mobileRow = (f: Finding, selection: MobileRowSelection) => (
    <FindingPhoneCard
      finding={f}
      selection={selection}
      onOpen={handleRowClick}
      menu={
        <FindingRowMenu
          size="icon"
          title={f.title}
          finding={f}
          onAction={(action) => handleRowAction(action, f)}
          canAssign={canAssignOne}
          canChangeStatus={canChangeStatusOne}
          canCreateTicket={canCreateTicket}
          canRemediate={hasPermission('findings:remediation:write') && remediationEnabled}
          canDelete={hasPermission('findings:delete')}
        />
      }
    />
  )

  // "View" on a group opens the list filtered to it, for every dimension
  // (research 24 P0-1). It is a push, not a replace: Back returns to the
  // grouped view with its filters, and the other filters are kept.
  const viewableGroup = groupBy !== null
  const viewGroup = (group: FindingGroup) => {
    if (!groupBy) return
    pushUrlSearch(
      buildDrillDownSearch(new URLSearchParams(window.location.search), groupBy, group.group_key)
    )
  }

  // Mark fixed works on a CVE's or an asset's in-progress findings (the
  // fix-applied action filters by CVE or asset only).
  const canMarkFixed = hasPermission(Permission.FindingsFixApply)
  const groupActions = (group: FindingGroup) => (
    <>
      {viewableGroup && (
        <Button
          variant="ghost"
          size="sm"
          className="h-7 px-2"
          onClick={() => viewGroup(group)}
          aria-label={t('findings.group.viewLabel', 'View the findings of {label}', {
            label: groupDisplayLabel(group),
          })}
        >
          {t('findings.group.view', 'View')}
        </Button>
      )}
      {canMarkFixed &&
        (group.group_type === 'cve' || group.group_type === 'asset') &&
        (group.stats?.in_progress ?? 0) > 0 && (
          <Button
            variant="outline"
            size="sm"
            className="h-7 px-2"
            onClick={() => setMarkFixedGroup(group)}
          >
            {t('findings.group.markFixed', 'Mark fixed')}
          </Button>
        )}
    </>
  )
  const canVerify = hasPermission(Permission.FindingsVerify)
  const verifyActions = (group: FindingGroup) =>
    canVerify ? <VerifyGroupActions group={group} onDone={refreshAfterDrawerChange} /> : null

  // Grouped by severity or source, every row would repeat its group's value.
  const groupColumnId = groupBy === 'severity' ? 'severity' : groupBy === 'source' ? 'source' : ''
  const groupedColumns = groupColumnId
    ? columns.filter(
        (c) => c.id !== groupColumnId && !('accessorKey' in c && c.accessorKey === groupColumnId)
      )
    : columns
  const groupedProps = {
    columns: groupedColumns,
    toRow: transformApiToUiFinding,
    pagination,
    onPaginationChange: setPagination,
    pageSizeOptions: PAGE_SIZES,
    onRowClick: handleRowClick,
    // Groups select their rows; "Select all that match" is for the flat list.
    bulk: findingsBulk ? { ...findingsBulk, matching: undefined } : undefined,
    selectMode: phoneSelect.selectMode,
    // A new grouping or view starts with nothing selected.
    resetSelectionKey: `${selectionEpoch}|${selectionScope}`,
    mobileRow,
    reloadKey: groupsReloadKey,
  }

  // Breadcrumb of a drill-down, rebuilt from the URL: Findings › By rule › X.
  const drillDim = drillOrigin(searchParams, GROUP_BY_DIMENSIONS)
  const drillBreadcrumb = drillDim ? (
    <DrillDownBreadcrumb
      className="mt-1"
      steps={[
        {
          label: t('findings.page.title', 'Findings'),
          onSelect: () => pushUrlSearch(new URLSearchParams()),
        },
        {
          label: t('findings.drill.by', 'By {dimension}', {
            dimension: t(GROUP_BY_LABEL_KEYS[drillDim], GROUP_BY_LABELS[drillDim]).toLowerCase(),
          }),
          onSelect: () => pushUrlSearch(buildGroupedSearch(searchParams, drillDim)),
        },
      ]}
      value={drillValue(searchParams, drillDim)}
      mono={drillDim === 'cve_id' || drillDim === 'rule_id'}
    />
  ) : undefined

  // The page's other actions, under More (`headerMoreItems`, built with the
  // title row's menu above so an item is never in both).

  // Under Compliance: the pass rate per benchmark, its controls failed first
  // and the assets of each control (nothing when there are none). It is the
  // list's content, under the chips row and above the rows, so the title row
  // and the toolbar never move when it loads; it folds to its heading.
  const benchmarks = showBenchmarks ? <ComplianceBenchmarksPanel /> : undefined

  // Held findings stay listed and counted; this line says how many they are.
  const heldCount = findingsResponse?.held_count ?? 0
  const heldField = filterContract?.fields.find((f) => f.name === 'verification_state')
  const beforeFlatRows =
    heldCount > 0 ? (
      <>
        <HeldForCheckCount
          count={heldCount}
          onShow={
            heldField
              ? () => replaceUrlSearch(withFilter(searchParams, heldField, 'in', ['held']))
              : undefined
          }
        />
        {benchmarks}
      </>
    ) : (
      benchmarks
    )

  // The title row and the list.
  const listRegion = (
    <>
      {!urlSettled ? (
        // A row of the title row's own height: the list under it never moves.
        <ListTitleRow
          titleTestId="findings-view-title"
          title={<Skeleton className="h-5 w-48 max-w-full" />}
        />
      ) : !verifyView && !(listBare && !groupBy) ? (
        primaryRow
      ) : null}
      {!urlSettled ? (
        // The render before the address bar holds this page's URL:
        // nothing here is real yet, and nothing is fetched.
        <FindingsTableSkeleton />
      ) : verifyView ? (
        <div className="space-y-3">
          {/* The view's title row, as every list view has one: the name at
              the start, the way back and Refresh at the end. They used to be
              toolbar tokens, which a phone moves into the Filters sheet, so
              the phone showed only a Filters and a Refresh button. */}
          <ListTitleRow
            data-testid="findings-verify-title-row"
            titleTestId="findings-view-title"
            title={t('findings.verify.title', 'Fixes awaiting verification')}
          >
            <Button
              variant="outline"
              size="sm"
              iconOnlyBelow="sm"
              onClick={() => setViewParam('')}
              aria-label={t('findings.verify.all', 'All findings')}
            >
              <ArrowLeft className="h-4 w-4 sm:me-2" aria-hidden />
              <span className="sr-only sm:not-sr-only">
                {t('findings.verify.all', 'All findings')}
              </span>
            </Button>
            {refreshButton}
          </ListTitleRow>
          <FindingGroupsTable
            {...groupedProps}
            dimension="cve_id"
            query={verifyQueueQuery(apiFilters)}
            statuses="fix_applied"
            renderGroupActions={verifyActions}
            emptyMessage={
              verifyNoCveTotal > 0
                ? t('findings.verify.noCveGroups', 'No fixes awaiting verification by CVE')
                : t('findings.verify.empty', 'No fixes awaiting verification')
            }
            emptyDescription={
              verifyNoCveTotal > 0
                ? t(
                    'findings.verify.noCveGroupsHint',
                    'The fixes below have no CVE: verify them one by one.'
                  )
                : t(
                    'findings.verify.emptyHint',
                    'Fixes that owners mark as applied wait here for a verifier.'
                  )
            }
          />
          <VerifyNoCveList
            query={verifyQueueNoCveQuery(apiFilters)}
            canVerify={canVerify}
            onOpen={(f) => handleRowClick(transformApiToUiFinding(f))}
            onDone={refreshAfterDrawerChange}
            onTotal={setVerifyNoCveTotal}
            reloadKey={groupsReloadKey}
          />
        </div>
      ) : groupBy ? (
        <FindingGroupsTable
          {...groupedProps}
          dimension={groupBy}
          query={apiFilters}
          renderGroupActions={groupActions}
          onViewGroup={viewableGroup ? viewGroup : undefined}
          onGroupsLoaded={(groups) =>
            setHasUnassignedGroup(groups.some((g) => g.group_key === 'unassigned'))
          }
          search={search}
          filterToggle={filterToggle}
          toolbarStart={toolbarStart}
          toolbarBelow={filterBar}
          beforeRows={benchmarks}
          toolbarEnd={toolbarEnd}
          emptyDescription={
            activeCount > 0
              ? t('findings.empty.tryRemoving', 'Try removing a filter or clearing them all.')
              : undefined
          }
        />
      ) : (
        <DataTable
          columns={columns}
          // Widths follow the header and the rows on screen; they settle once
          // per filter set (paging and sorting keep them).
          sizingKey={dataSetKey}
          // The first load keeps the real toolbar and chips row over
          // placeholder rows: nothing above the rows moves when they arrive.
          isLoading={!findingsResponse && findingsLoading}
          data={listForbidden ? NO_FINDINGS : findings}
          showToolbar={!listBare}
          staleAt={listReadAt}
          refreshFailed={listRefetchFailed}
          onRefresh={() => void handleRefresh()}
          countUnavailable={countUnknown}
          isRefreshing={findingsValidating}
          refreshingLabel={t('findings.list.refreshing', 'Refreshing findings')}
          showSearch={false}
          search={search}
          filterToggle={filterToggle}
          toolbarStart={toolbarStart}
          toolbarEnd={toolbarEnd}
          toolbarBelow={filterBar}
          beforeRows={beforeFlatRows}
          getRowId={(f) => f.id}
          manualPagination
          rowCount={countUnknown ? undefined : reachable.rows}
          rowCountCapped={totalCapped || reachable.capped}
          pagination={pagination}
          onPaginationChange={setPagination}
          pageSizeOptions={PAGE_SIZES}
          paginationNoun={t('findings.list.paginationNoun', 'findings')}
          sorting={sorting}
          onSortingChange={handleSortingChange}
          // No bulk action for this user: no checkbox column either.
          bulk={findingsBulk}
          selectMode={phoneSelect.selectMode}
          resetSelectionKey={`${selectionEpoch}|${selectionScope}`}
          onRowClick={handleRowClick}
          rowTone={findingRowTone}
          mobileRow={mobileRow}
          columnVisibility={columnVisibility}
          onColumnVisibilityChange={onColumnVisibilityChange}
          density={savedId ? decodeDensity(urlDensity ?? viewDensity) : undefined}
          onDensityChange={savedId ? onDensityChange : undefined}
          showSelectionCount={false}
          emptyState={
            <FindingsEmptyState
              kind={emptyKind}
              hiddenCount={typeof hiddenByFilters === 'number' ? hiddenByFilters : undefined}
              stateLabel={lens === 'all' ? undefined : t(lensLabelKey(lens), lens)}
              filterCount={activeCount}
              hasSearch={searchQuery.trim() !== ''}
              canImport={canImport}
              canRunScan={hasPermission(Permission.ScansWrite)}
              canOpenIntegrations={hasPermission(Permission.IntegrationsRead)}
              onImport={() => setImportDialogOpen(true)}
              onClearFilters={clearAllFilters}
              onSearchAllStates={lens !== 'all' ? () => setLensParam('all') : undefined}
              denial={denialText}
              practice={practiceView}
              reach={dataReach}
            />
          }
          errorState={
            error && invalidFilterParams(error) ? (
              <InvalidFilterNotice
                params={invalidFilterParams(error) ?? []}
                onRemove={(names) => {
                  const next = new URLSearchParams(window.location.search)
                  for (const n of names) next.delete(n)
                  next.delete('page')
                  replaceUrlSearch(next)
                }}
              />
            ) : listLoadFailed ? (
              <ErrorState
                title={t('findings.list.errorTitle', 'findings')}
                error={error}
                onRetry={() => void mutateFindings()}
              />
            ) : undefined
          }
        />
      )}
    </>
  )

  return (
    <>
      <Main>
        <PageStack>
          <PageHeader title={t('findings.page.title', 'Findings')} description={drillBreadcrumb}>
            {/* One primary action (Triage) and single buttons: the page's other
              actions are under More, never a split button. */}
            <ActionMenu
              title={t('findings.page.title', 'Findings')}
              label={t('common.actionMenu.label', 'Actions for {name}', {
                name: t('findings.page.title', 'Findings'),
              })}
              items={headerMoreItems}
              trigger={
                <Button
                  variant="outline"
                  size="icon"
                  aria-label={t('findings.header.more', 'More actions')}
                >
                  <MoreHorizontal aria-hidden />
                </Button>
              }
            />
            {hasPermission('findings:write') && !listForbidden && !noTeam && (
              <Button
                iconOnlyBelow="sm"
                variant="outline"
                size="sm"
                onClick={() => setCreateDialogOpen(true)}
                aria-label={t('findings.header.addFinding', 'Add finding')}
              >
                <Plus className="h-4 w-4 sm:me-2" aria-hidden />
                <span className="sr-only sm:not-sr-only">
                  {t('findings.header.finding', 'Finding')}
                </span>
              </Button>
            )}
            {canGiveToAI && matchingFilter && total > 0 && !listForbidden && !noTeam && (
              <Button
                iconOnlyBelow="sm"
                variant="outline"
                size="sm"
                onClick={() =>
                  setAISelection({ kind: 'filter', filter: matchingFilter, total, totalCapped })
                }
                aria-label={t('aiWork.start.action', 'Give to AI')}
              >
                <Sparkles className="h-4 w-4" aria-hidden /> {/* decoration-ok: the AI icon */}
                <span className="sr-only sm:not-sr-only">
                  {t('aiWork.start.action', 'Give to AI')}
                </span>
              </Button>
            )}
            {/* The one primary action of the page: deciding, for someone who may
              change a finding's status. With nothing to triage it stays, as a
              secondary button that opens the same view. */}
            {canTriageFindings && !listForbidden && !noTeam && (
              <Button
                size="sm"
                // Primary until the count says there is nothing to triage, so the
                // page's main action does not start light and turn ink.
                variant={triageKnown && triageCount === 0 ? 'outline' : 'default'}
                onClick={openTriage}
                aria-keyshortcuts="t"
              >
                <ListChecks className="h-4 w-4" aria-hidden />
                {t('findings.header.triage', 'Triage')}
                <DecorativeText
                  as="kbd"
                  text="t"
                  className="ms-2 hidden rounded border border-current/30 px-1 font-sans text-xs sm:inline"
                />
              </Button>
            )}
          </PageHeader>

          <>
            <div className="flex items-start">
              <FilterPanelSlot
                open={filtersOpen}
                onClose={() => setFiltersOpen(false)}
                id="finding-filters"
                label={t('findings.filters.title', 'Finding filters')}
              >
                {facetPanel}
              </FilterPanelSlot>

              <div className="min-w-0 flex-1 space-y-3">{listRegion}</div>
            </div>

            <FilterSheet
              open={filterSheetOpen}
              onOpenChange={setFilterSheetOpen}
              title={t('findings.filters.title', 'Finding filters')}
              resultLabel={
                totalCapped
                  ? t('findings.filters.showCapped', 'Show {count}+ findings', {
                      count: formatNumber(total),
                    })
                  : t(
                      'findings.filters.show',
                      'Show {count, plural, one {# finding} other {# findings}}',
                      { count: total }
                    )
              }
            >
              {facetPanel}
            </FilterSheet>
          </>
        </PageStack>
      </Main>

      {/* Mark Fixed Dialog */}
      {markFixedGroup && (
        <MarkFixedDialog
          open={!!markFixedGroup}
          onOpenChange={(open) => {
            if (!open) setMarkFixedGroup(null)
          }}
          groupKey={markFixedGroup.group_key}
          groupType={markFixedGroup.group_type}
          groupLabel={markFixedGroup.label}
          findingCount={markFixedGroup.stats.in_progress}
          onSuccess={() => {
            setMarkFixedGroup(null)
            mutateFindings()
            mutateStats()
          }}
        />
      )}

      <AutoAssignDialog
        open={autoAssignOpen}
        onOpenChange={setAutoAssignOpen}
        onSuccess={() => mutateFindings()}
      />

      {/* Create Jira Ticket Dialog */}
      {ticketFinding && (
        <CreateTicketDialog
          findingId={ticketFinding.id}
          findingTitle={ticketFinding.title}
          open={!!ticketFinding}
          onOpenChange={(open) => {
            if (!open) setTicketFinding(null)
          }}
        />
      )}

      {/* Task from the list's filters: mounted only while open. */}
      {canQueryTask && taskQuery && (
        <CreateTaskFromQueryDialog
          open
          onOpenChange={(o) => {
            if (!o) setTaskQuery(null)
          }}
          initialQuery={taskQuery.query}
          ignoredFilters={taskQuery.ignored}
        />
      )}

      {/* Mounted only while open: the dialog reads members, groups, tasks and
          campaigns, so keeping it always-mounted would fire those (gated-module)
          requests on every Findings page load. */}
      {remedFindings && (
        <AddFindingsToTaskDialog
          open
          onOpenChange={(open) => {
            if (!open) setRemedFindings(null)
          }}
          findings={remedFindings}
          onDone={clearSelection}
        />
      )}

      {/* Finding Quick View Drawer */}
      <FindingDetailDrawer
        finding={selectedFinding}
        open={drawerOpen}
        listNav={drawerListNav}
        onOpenChange={setDrawerOpen}
        onStatusChange={refreshAfterDrawerChange}
        onSeverityChange={refreshAfterDrawerChange}
        onAssigneeChange={refreshAfterDrawerChange}
      />

      {/* Create Finding Dialog */}
      <CreateFindingDialog
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onSuccess={() => {
          mutateFindings()
          mutateStats()
        }}
      />

      {/* Import results from other tools */}
      <ImportResultsDialog
        open={importDialogOpen}
        onOpenChange={setImportDialogOpen}
        onImported={() => {
          mutateFindings()
          mutateStats()
        }}
      />

      {canGiveToAI && (
        <StartCheckDialog
          open={!!aiSelection}
          onOpenChange={(open) => !open && setAISelection(null)}
          selection={aiSelection}
        />
      )}

      {/* Bulk Dismiss: false positive or accepted risk, previewed by the server. */}
      {canBulkDismiss && (
        <BulkDismissDialog
          open={dismissOpen}
          onOpenChange={setDismissOpen}
          selection={dismissSelection}
          onApplied={(result) => {
            clearSelection()
            void handleRefresh()
            void announceDismissResult(
              t,
              result,
              () => void handleRefresh(),
              hasPermission(Permission.FindingsApprove)
                ? { load: approvalBatchApi.get, open: setSelfApproveGroup }
                : undefined
            )
          }}
          onCreateRule={
            hasPermission(Permission.SuppressionsWrite)
              ? (defaults) => {
                  setDismissOpen(false)
                  setRuleDefaults(defaults ?? {})
                }
              : undefined
          }
        />
      )}
      {/* Approve myself: the group a Dismiss created, when nobody else can approve it. */}
      {selfApproveGroup && (
        <FindingSelfApproveDialog
          batch={selfApproveGroup}
          onOpenChange={(open) => {
            if (!open) setSelfApproveGroup(null)
          }}
          onApproved={() => void handleRefresh()}
        />
      )}
      {/* Mounted only when Dismiss suggests a rule instead. */}
      {ruleDefaults !== null && (
        <SuppressionFormDialog
          open
          onOpenChange={(open) => {
            if (!open) setRuleDefaults(null)
          }}
          defaults={ruleDefaults}
          onSuccess={() => void handleRefresh()}
        />
      )}

      {/* Bulk status move (confirmed, in progress) and bulk assignment. */}
      <ConfirmDialog
        open={bulkPending !== null}
        onOpenChange={(open) => {
          if (!open) setBulkPending(null)
        }}
        title={bulkPendingText.title}
        desc={bulkPendingText.desc}
        confirmText={bulkPendingText.button}
        disabled={bulkBusy}
        handleConfirm={async () => {
          const pending = bulkPending
          if (!pending) return
          if (pending.kind === 'assign') await handleBulkAssign(pending.user.id)
          else await handleBulkStatusChange(pending.status)
          setBulkPending(null)
        }}
      >
        {!byFilter && (
          <ConfirmSample
            names={selectedFindings.map((f) => f.title)}
            total={selectedFindingIds.length}
          />
        )}
        {bulkPending && (
          <BulkChangePreview
            selection={
              bulkSelection?.kind === 'filter'
                ? { kind: 'filter', total: bulkSelection.total }
                : { kind: 'ids', ids: selectedFindingIds }
            }
            status={bulkPending.kind === 'status' ? bulkPending.status : undefined}
            onResults={(status, results) => setBulkPreview({ status, results })}
          />
        )}
      </ConfirmDialog>

      {/* Bulk resolve: closes every selected finding at once. */}
      <ConfirmDialog
        open={bulkResolveOpen}
        onOpenChange={setBulkResolveOpen}
        title={
          selectedTotal === 1
            ? t('confirm.finding.bulkResolveTitleOne', 'Resolve 1 finding?')
            : t('confirm.finding.bulkResolveTitle', 'Resolve {count} findings?', {
                count: selectedTotal,
              })
        }
        desc={t(
          'confirm.finding.bulkResolveDesc',
          'The selected findings are closed as resolved and leave the open work queues and SLA tracking.'
        )}
        confirmText={
          selectedTotal === 1
            ? t('confirm.finding.resolveOne', 'Resolve 1 finding')
            : t('confirm.finding.resolveMany', 'Resolve {count} findings', {
                count: selectedTotal,
              })
        }
        destructive
        disabled={!bulkResolveNote.trim() || bulkBusy}
        handleConfirm={async () => {
          if (await handleBulkStatusChange('resolved', bulkResolveNote.trim())) {
            setBulkResolveNote('')
            setBulkResolveOpen(false)
          }
        }}
      >
        {!byFilter && (
          <ConfirmSample
            names={selectedFindings.map((f) => f.title)}
            total={selectedFindingIds.length}
          />
        )}
        {bulkResolveOpen && (
          <BulkChangePreview
            selection={
              bulkSelection?.kind === 'filter'
                ? { kind: 'filter', total: bulkSelection.total }
                : { kind: 'ids', ids: selectedFindingIds }
            }
            status="resolved"
            note={bulkResolveNote}
            onResults={(status, results) => setBulkPreview({ status, results })}
          />
        )}
        {/* A bulk resolve reads no verification checklist: it is attested and needs a note. */}
        <div className="space-y-2">
          <Label htmlFor="bulk-resolve-note">
            {t('findings.statusNote.label', 'Note (required)')}
          </Label>
          <Textarea
            id="bulk-resolve-note"
            value={bulkResolveNote}
            maxLength={1000}
            rows={3}
            placeholder={t(
              'findings.statusNote.placeholder',
              'e.g. Upgraded the library to 4.2 in release 2026.10'
            )}
            onChange={(e) => setBulkResolveNote(e.target.value)}
          />
        </div>
      </ConfirmDialog>

      {/* Delete Confirmation Dialog */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        title={
          findingToDelete
            ? t('confirm.finding.deleteTitleNamed', 'Delete the finding "{name}"?', {
                name: findingToDelete.title,
              })
            : t('confirm.finding.deleteTitle', 'Delete this finding?')
        }
        desc={t(
          'confirm.finding.deleteDesc',
          'The finding is permanently deleted with its comments, activity and evidence. This cannot be undone.'
        )}
        typeToConfirm={
          // A masked title cannot be typed back: the short id is asked for instead.
          findingToDelete
            ? confirmName(
                hasSecretMask(findingToDelete.title) ? '' : findingToDelete.title,
                findingToDelete.id
              )
            : undefined
        }
        confirmText={
          isDeleting ? (
            <>
              <Loader2 className="me-2 h-4 w-4 animate-spin" />
              {t('confirm.deleting', 'Deleting…')}
            </>
          ) : (
            t('confirm.finding.deleteButton', 'Delete finding')
          )
        }
        destructive
        isLoading={isDeleting}
        handleConfirm={handleDeleteConfirm}
      >
        {findingToDelete && (
          <div className="rounded-lg border bg-muted/50 p-3 my-2">
            <p className="font-medium truncate">{findingToDelete.title}</p>
            <p className="text-sm text-muted-foreground">
              {t('findings.delete.severity', '{severity} severity', {
                severity: (findingToDelete.severity in SEVERITY_DOT_COLORS
                  ? severityLabel(findingToDelete.severity as SeverityLevel)
                  : findingToDelete.severity
                ).toUpperCase(),
              })}
            </p>
            {findingToDelete.scanner && (
              <p className="text-sm text-muted-foreground">{findingToDelete.scanner}</p>
            )}
          </div>
        )}
      </ConfirmDialog>
    </>
  )
}

/** Whether an element is at least `min` px wide, kept current (false until measured). */
function useWideRow(min: number): [boolean, (el: HTMLElement | null) => void] {
  const [wide, setWide] = useState(false)
  const observer = useRef<ResizeObserver | null>(null)
  const ref = useCallback(
    (el: HTMLElement | null) => {
      observer.current?.disconnect()
      observer.current = null
      if (!el) return
      const read = () => setWide(el.getBoundingClientRect().width >= min)
      read()
      if (typeof ResizeObserver === 'undefined') return
      observer.current = new ResizeObserver(read)
      observer.current.observe(el)
    },
    [min]
  )
  return [wide, ref]
}
