'use client'

import { assetRiskScan } from '@/features/shared/lib/risk-scan'
import { descriptionAddsInfo } from '@/features/findings/lib/description-adds-info'
import { Tag } from '@/components/ui/tag'
import { Counter } from '@/components/ui/counter'
import { initials } from '@/lib/initials'
import { BranchStatusBadge } from './branch-status-badge'
import { BranchVsDefault } from './branch-vs-default'
import { BreakText } from '@/features/shared/components/break-text'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { RepositoryOverview } from './repository-overview'
import { FINDING_ROW, FINDING_ROW_BADGES, FINDING_ROW_TEXT } from '../lib/finding-row'
import { commitReported, formatTimeAgo } from '../lib/time-ago'
import { slaStateClass } from '@/lib/sla-colors'
import { StatusLozenge } from '@/components/ui/status-lozenge'
import { DashedCircleGlyph, RingDotGlyph, type StatusGlyph } from '@/components/ui/status-glyphs'
import type { StatusTone } from '@/lib/status-colors'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { deleteAssetSafely } from '@/features/assets/lib/safe-delete'
import { CIRepositorySummaryCard } from '@/features/ci-runners/components/ci-repository-summary'
import { AssetDeleteDialogShared } from '@/features/assets/components/asset-delete-dialog-shared'
import { useState, useMemo, useCallback, useEffect } from 'react'
import { csrfFetch, get } from '@/lib/api/client'
import { useFindingsApi } from '@/features/findings/api/use-findings-api'
import type { ApiFinding } from '@/features/findings/api/finding-api.types'
import { useRouter, useSearchParams } from 'next/navigation'
import { Main } from '@/components/layout'
import {
  DataTableRowActions,
  EmptyState,
  ErrorState,
  DangerZone,
  DangerZoneItem,
  ListToolbar,
} from '@/features/shared'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { ActionMenu } from '@/components/ui/action-menu'
import { FilterSelect } from '@/features/shared/components/filter-select'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger, TabsCount } from '@/components/ui/tabs'
import { AssetSlaPolicyCard } from '@/features/sla/components/sla-windows'
import { useSearchQuery } from '@/hooks/use-search-query'
import { Skeleton } from '@/components/ui/skeleton'
import { toast } from 'sonner'
import {
  ArrowLeft,
  GitBranch,
  MoreHorizontal,
  Eye,
  Trash2,
  Shield,
  AlertTriangle,
  Copy,
  RefreshCw,
  Lock,
  Globe,
  ExternalLink,
  Github,
  GitlabIcon,
  Cloud,
  Clock,
  FileCode,
  Settings,
  GitMerge,
  MessageSquare,
  ChevronRight,
  Layers,
  Timer,
  Loader2,
} from 'lucide-react'
import {
  useRepository,
  useBranchFigures,
  useRepositoryBranchPage,
  type RepositoryView,
  type SCMProvider,
  type Severity,
  type BranchStatus,
  type SLAStatus,
  type ScannerType,
  SCM_PROVIDER_LABELS,
  SLA_STATUS_LABELS,
  SCANNER_TYPE_LABELS,
} from '@/features/repositories'
import { useArchiveAssets } from '@/features/assets/components/inventory/mark-out-of-scope-action'
import { DefaultBranchNotice, SetDefaultBranchDialog } from './set-default-branch-dialog'
import { resolveScmProvider } from '@/features/repositories/lib/scm-provider'
import { type FindingStatus } from '@/features/findings/types/finding.types'
import { FindingStatusBadge } from '@/features/findings/components/finding-status-badge'

// Additional types for detail page
type Repository = RepositoryView
type TriageStatus = 'needs_triage' | 'triaged' | 'escalated'
type DetailTab = 'overview' | 'branches' | 'findings' | 'components' | 'activity' | 'settings'

// Labels
const STATUS_LABELS: Record<string, string> = {
  active: 'Active',
  inactive: 'Inactive',
  archived: 'Archived',
  pending: 'Pending',
  completed: 'Completed',
  failed: 'Failed',
}

const VISIBILITY_LABELS: Record<string, string> = {
  public: 'Public',
  private: 'Private',
  internal: 'Internal',
}

const TRIAGE_STATUS_LABELS: Record<TriageStatus, string> = {
  needs_triage: 'Needs triage',
  triaged: 'Triaged',
  escalated: 'Escalated',
}

// Branch detail type — maps from API Branch type
interface BranchDetail {
  id: string
  name: string
  type: 'main' | 'develop' | 'feature' | 'release' | 'hotfix' | 'other'
  is_default: boolean
  is_protected: boolean
  scan_status: BranchStatus
  last_commit_sha: string
  last_commit_message: string
  last_commit_author: string
  last_commit_author_avatar?: string
  last_commit_at: string
  findings_summary: {
    total: number
    by_severity: { critical: number; high: number; medium: number; low: number; info: number }
  }
  compared_to_default?: {
    new_findings: number
    resolved_findings: number
  }
  last_scanned_at?: string
  comparable?: boolean
  not_comparable_reason?: string
}

interface FindingDetail {
  id: string
  title: string
  description: string
  severity: Severity
  status: FindingStatus
  triage_status: TriageStatus
  scanner_type: ScannerType
  file_path?: string
  line_start?: number
  branches: string[]
  sla_status: SLAStatus
  sla_days_remaining?: number
  first_detected_at: string
  assigned_to_name?: string
  assigned_to_avatar?: string
  comments_count: number
  cwe_ids?: string[]
}

/** Map API Branch to local BranchDetail shape */
function mapBranchToDetail(b: import('@/features/repositories').Branch): BranchDetail {
  return {
    id: b.id,
    name: b.name,
    type: b.type as BranchDetail['type'],
    is_default: b.isDefault,
    is_protected: b.isProtected,
    scan_status: b.scanStatus || 'not_scanned',
    last_commit_sha: b.lastCommitSha || '',
    last_commit_message: b.lastCommitMessage || '',
    last_commit_author: b.lastCommitAuthor || '',
    last_commit_at: b.lastCommitAt || '',
    findings_summary: {
      total: b.findingsSummary?.total ?? 0,
      by_severity: {
        critical: b.findingsSummary?.bySeverity?.critical ?? 0,
        high: b.findingsSummary?.bySeverity?.high ?? 0,
        medium: b.findingsSummary?.bySeverity?.medium ?? 0,
        low: b.findingsSummary?.bySeverity?.low ?? 0,
        info: b.findingsSummary?.bySeverity?.info ?? 0,
      },
    },
    compared_to_default: b.comparedToDefault
      ? {
          new_findings: b.comparedToDefault.newFindings,
          resolved_findings: b.comparedToDefault.resolvedFindings,
        }
      : undefined,
    last_scanned_at: b.lastScannedAt,
    comparable: b.comparable,
    not_comparable_reason: b.notComparableReason,
  }
}

/** Map API finding response to the local FindingDetail shape used by the UI */
function mapApiFindingToDetail(f: ApiFinding): FindingDetail {
  return {
    id: f.id,
    title: f.title || f.message,
    description: f.description || f.message,
    severity: f.severity as Severity,
    status: f.status as FindingStatus,
    triage_status: f.is_triaged ? 'triaged' : 'needs_triage',
    scanner_type: f.source as ScannerType,
    file_path: f.file_path,
    line_start: f.start_line,
    branches: [
      ...new Set(
        [f.first_detected_branch, f.last_seen_branch].filter((b): b is string => !!b && b !== '')
      ),
    ],
    sla_status: (f.sla_status as SLAStatus) || 'not_applicable',
    sla_days_remaining: undefined,
    first_detected_at: f.first_detected_at || f.created_at,
    assigned_to_name: f.assigned_to_user?.name,
    assigned_to_avatar: '',
    comments_count: f.comments_count || 0,
    cwe_ids: f.cwe_ids,
  }
}

// ============================================
// API Response Types & Transformation
// ============================================

interface ApiAssetResponse {
  id: string
  tenant_id?: string
  name: string
  type: string
  criticality: string
  status: string
  scope: string
  exposure: string
  risk_score: number
  finding_count: number
  /** When a scan last reached it (`at` null: never); absent = not known. */
  last_scan?: { at?: string | null }
  description?: string
  tags?: string[]
  metadata?: Record<string, unknown>
  first_seen: string
  last_seen: string
  created_at: string
  updated_at: string
  repository?: {
    asset_id: string
    repo_id?: string
    full_name: string
    scm_connection_id?: string
    scm_provider: string
    scm_organization?: string
    visibility?: string
    default_branch?: string
    host_default_branch?: string
    language?: string
    languages?: string[]
    topics?: string[]
    description?: string
    web_url?: string
    clone_url?: string
    created_at_source?: string
    updated_at_source?: string
    pushed_at_source?: string
    branch_count?: number
    commit_count?: number
    contributor_count?: number
    open_pr_count?: number
    size_kb?: number
    is_fork?: boolean
    is_archived?: boolean
    is_disabled?: boolean
    is_template?: boolean
    has_issues?: boolean
    has_wiki?: boolean
    scan_settings?: {
      enabled_scanners: string[]
      auto_scan: boolean
      scan_on_push: boolean
      scan_on_pr: boolean
      schedule?: string
      branch_patterns?: string[]
    }
    sync_status?: string
    last_synced_at?: string
    last_scanned_at?: string
    findings_summary?: {
      total: number
      by_severity: {
        critical: number
        high: number
        medium: number
        low: number
        info: number
      }
      by_status?: Partial<Record<FindingStatus, number>>
    }
    components_summary?: {
      total: number
      vulnerable: number
      outdated: number
    }
    quality_gate_status?: string
    compliance_status?: string
    created_at?: string
    updated_at?: string
  }
}

function transformToRepositoryView(asset: ApiAssetResponse): RepositoryView {
  const repo = asset.repository

  // Map API scope to AssetScope type
  const scopeMap: Record<string, string> = {
    in_scope: 'internal',
    out_of_scope: 'external',
    pending_review: 'unknown',
    internal: 'internal',
    external: 'external',
    cloud: 'cloud',
    partner: 'partner',
    vendor: 'vendor',
    shadow: 'shadow',
  }

  // Map API exposure to ExposureLevel type
  const exposureMap: Record<string, string> = {
    external: 'public',
    internal: 'private',
    unknown: 'unknown',
    public: 'public',
    restricted: 'restricted',
    private: 'private',
    isolated: 'isolated',
  }

  // Build findings summary with all required fields
  const baseFindingsSummary = repo?.findings_summary || {
    total: asset.finding_count,
    by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  }

  // Ensure by_status has all required fields including 'confirmed'
  const apiByStatus = baseFindingsSummary.by_status || {}
  const findingsSummary = {
    total: baseFindingsSummary.total,
    by_severity: baseFindingsSummary.by_severity,
    by_status: {
      new: (apiByStatus as Record<string, number>).new || 0,
      confirmed: (apiByStatus as Record<string, number>).confirmed || 0,
      in_progress: (apiByStatus as Record<string, number>).in_progress || 0,
      resolved: (apiByStatus as Record<string, number>).resolved || 0,
      false_positive: (apiByStatus as Record<string, number>).false_positive || 0,
      accepted: (apiByStatus as Record<string, number>).accepted || 0,
    },
    by_type: {
      sast: 0,
      sca: 0,
      secret: 0,
      iac: 0,
      container: 0,
      dast: 0,
    },
  }

  // Build scan settings with typed enabled_scanners
  const scanSettings = {
    enabled_scanners: (repo?.scan_settings?.enabled_scanners || []) as ScannerType[],
    auto_scan: repo?.scan_settings?.auto_scan ?? false,
    scan_on_push: repo?.scan_settings?.scan_on_push ?? false,
    scan_on_pr: repo?.scan_settings?.scan_on_pr,
    branch_patterns: repo?.scan_settings?.branch_patterns,
  }

  return {
    // Base Asset fields
    id: asset.id,
    type: 'repository',
    name: asset.name,
    description: asset.description || repo?.description || '',
    criticality: asset.criticality as CriticalityLevel,
    status: asset.status as 'active' | 'inactive' | 'archived' | 'pending',
    scope: (scopeMap[asset.scope] || 'internal') as
      'internal' | 'external' | 'cloud' | 'partner' | 'vendor' | 'shadow',
    exposure: (exposureMap[asset.exposure] || 'unknown') as
      'public' | 'restricted' | 'private' | 'isolated' | 'unknown',
    riskScore: asset.risk_score,
    findingCount: asset.finding_count,
    lastScan: asset.last_scan,
    tags: asset.tags || [],
    firstSeen: asset.first_seen,
    lastSeen: asset.last_seen,
    createdAt: asset.created_at,
    updatedAt: asset.updated_at,
    metadata: asset.metadata || {},
    // UI-friendly snake_case fields
    // Never guess a provider: a repository made by CI ingest carries none, so
    // it is read from the repository's host, else shown as a neutral "Git".
    scm_provider: resolveScmProvider({
      scmProvider: repo?.scm_provider,
      hosts: [repo?.web_url, repo?.clone_url, repo?.full_name, asset.name],
    }),
    scm_organization: repo?.scm_organization,
    // Not known stays not known: no "main", no "private".
    default_branch: repo?.default_branch || undefined,
    host_default_branch: repo?.host_default_branch,
    visibility: (repo?.visibility || undefined) as RepositoryView['visibility'],
    primary_language: repo?.language,
    risk_score: asset.risk_score,
    sync_status: (repo?.sync_status || 'synced') as 'synced' | 'syncing' | 'pending' | 'error',
    compliance_status: (repo?.compliance_status || 'not_assessed') as
      'compliant' | 'non_compliant' | 'partial' | 'not_assessed',
    quality_gate_status: (repo?.quality_gate_status || 'not_computed') as
      'passed' | 'failed' | 'warning' | 'not_computed',
    findings_summary: findingsSummary,
    components_summary: repo?.components_summary,
    scan_settings: scanSettings,
    last_scanned_at: repo?.last_scanned_at,
    // Repository extension for UI (all required fields with defaults)
    repository: repo
      ? {
          assetId: asset.id,
          repoId: repo.repo_id,
          fullName: repo.full_name,
          scmOrganization: repo.scm_organization,
          cloneUrl: repo.clone_url,
          webUrl: repo.web_url,
          defaultBranch: repo.default_branch,
          visibility: (repo.visibility || undefined) as RepositoryView['visibility'],
          language: repo.language,
          languages: repo.languages as Record<string, number> | undefined,
          topics: repo.topics,
          // Required stats with defaults
          stars: 0,
          forks: 0,
          watchers: 0,
          openIssues: 0,
          contributorsCount: repo.contributor_count || 0,
          sizeKb: repo.size_kb || 0,
          branchCount: repo.branch_count || 0,
          protectedBranchCount:
            ((repo as Record<string, unknown>).protected_branch_count as number) || 0,
          componentCount: ((repo as Record<string, unknown>).component_count as number) || 0,
          vulnerableComponentCount:
            ((repo as Record<string, unknown>).vulnerable_component_count as number) || 0,
          findingCount: asset.finding_count,
          scanEnabled: scanSettings.auto_scan,
          lastScannedAt: repo.last_scanned_at,
        }
      : undefined,
  }
}

import { cn, sanitizeExternalUrl } from '@/lib/utils'
import { useModuleEnabled } from '@/features/integrations/api/use-tenant-modules'
import { copyToClipboard } from '@/lib/clipboard'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { getErrorMessage } from '@/lib/api/error-handler'
import { safeAvatarSrc } from '@/lib/safe-href'
import { SEVERITY_LEVELS } from '@/lib/severity'
import { useSeverityLabel } from '@/hooks/use-scale-labels'
import type { CriticalityLevel } from '@/lib/criticality'

// ============================================
// Helper Components
// ============================================

/** The provider's name, or a neutral "Git" when the host is not known. */
function scmProviderLabel(provider: SCMProvider | null): string {
  return provider ? SCM_PROVIDER_LABELS[provider] : 'Git'
}

function ProviderIcon({
  provider,
  className,
}: {
  provider: SCMProvider | null
  className?: string
}) {
  switch (provider) {
    case 'github':
      return <Github className={cn('h-4 w-4', className)} />
    case 'gitlab':
      return <GitlabIcon className={cn('h-4 w-4', className)} />
    case 'bitbucket':
    case 'azure_devops':
      return <Cloud className={cn('h-4 w-4', className)} />
    default:
      return <GitBranch className={cn('h-4 w-4', className)} />
  }
}

export { BranchStatusBadge }

function SeverityCountBadge({ severity, count }: { severity: Severity; count?: number }) {
  const severityLabel = useSeverityLabel()
  return (
    <SeverityBadge severity={severity} variant="soft">
      {count !== undefined ? `${count} ${severityLabel(severity)}` : undefined}
    </SeverityBadge>
  )
}

const TRIAGE_LOZENGE: Record<TriageStatus, { tone: StatusTone; icon: StatusGlyph }> = {
  needs_triage: { tone: 'triage', icon: DashedCircleGlyph },
  triaged: { tone: 'open', icon: RingDotGlyph },
  escalated: { tone: 'waiting', icon: Clock },
}

/** The triage state of a repository finding: a workflow StatusLozenge. */
export function TriageStatusBadge({ status }: { status: TriageStatus }) {
  const { t } = useTranslation()
  const { tone, icon } = TRIAGE_LOZENGE[status]
  return (
    <StatusLozenge
      tone={tone}
      icon={icon}
      value={status}
      label={t(`repositories.triage.${status}`, TRIAGE_STATUS_LABELS[status])}
    />
  )
}

function SLAStatusBadge({ status, daysRemaining }: { status: SLAStatus; daysRemaining?: number }) {
  const { t } = useTranslation()
  if (status === 'not_applicable') return null
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium',
        slaStateClass(status)
      )}
    >
      <Timer className="h-3 w-3" />
      {daysRemaining !== undefined && daysRemaining >= 0
        ? t('assets.repository.sla.daysLeft', '{days}d left', { days: daysRemaining })
        : daysRemaining !== undefined
          ? t('assets.repository.sla.daysOverdue', '{days}d overdue', {
              days: Math.abs(daysRemaining),
            })
          : t(`findings.sla.${status}`, SLA_STATUS_LABELS[status])}
    </span>
  )
}

// ============================================
// Tab Components
// ============================================

// Branches Tab
interface ComparisonResult {
  base_branch: string
  compare_branch: string
  new_findings: number
  resolved_findings: number
  common_findings: number
  new_by_severity: Record<string, number>
  new_items?: Array<{
    id: string
    title: string
    severity: string
    file_path?: string
    source: string
  }>
}

function BranchesTab({
  branches,
  total,
  repositoryName,
  repositoryId,
  onViewBranchFindings,
  defaultBranchName,
  onSetDefaultBranch,
}: {
  branches: BranchDetail[]
  /** How many branches the repository has; the list holds up to 100. */
  total: number
  repositoryName: string
  repositoryId: string
  /** The repository's default branch, also when it is not in the list. */
  defaultBranchName?: string
  /** Opens "Set default branch", for a branch when given; absent without the permission. */
  onSetDefaultBranch?: (name?: string) => void
  onViewBranchFindings?: (branchName: string) => void
}) {
  const [_selectedBranch, setSelectedBranch] = useState<string | null>(null)
  const defaultBranch = branches.find((b) => b.is_default)
  // Findings are compared with the default branch only when it was scanned.
  const defaultTotal =
    defaultBranch && defaultBranch.scan_status !== 'not_scanned'
      ? defaultBranch.findings_summary.total
      : undefined
  const [chosenBase, setBaseBranch] = useState<string>('')
  const baseBranch = chosenBase || defaultBranch?.name || ''
  const [chosenCompare, setCompareBranch] = useState<string>('')
  const compareBranch = chosenCompare === baseBranch ? '' : chosenCompare
  const { t } = useTranslation()
  const [comparison, setComparison] = useState<ComparisonResult | null>(null)
  const [isComparing, setIsComparing] = useState(false)

  const handleCompare = async () => {
    if (!baseBranch || !compareBranch) {
      toast.error(t('assets.repository.branches.selectBoth', 'Select both branches to compare'))
      return
    }
    setIsComparing(true)
    try {
      const params = new URLSearchParams({ base: baseBranch, compare: compareBranch })
      const data = await get<ComparisonResult>(
        `/api/v1/repositories/${encodeURIComponent(repositoryId)}/branches/compare?${params}`
      )
      setComparison(data)
    } catch {
      toast.error(t('assets.repository.branches.compareFailed', 'Could not compare branches'))
    } finally {
      setIsComparing(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* Branch comparison: needs two branches. */}
      {branches.length > 1 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <GitMerge className="h-4 w-4" />
              {t('assets.repository.branches.compareTitle', 'Compare branches')}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <Select value={baseBranch} onValueChange={setBaseBranch}>
                <SelectTrigger className="w-[200px]">
                  <SelectValue
                    placeholder={t('assets.repository.branches.baseBranch', 'Base branch')}
                  />
                </SelectTrigger>
                <SelectContent>
                  {branches.map((branch) => (
                    <SelectItem key={branch.id} value={branch.name}>
                      {branch.name}{' '}
                      {branch.is_default &&
                        t('assets.repository.branches.defaultSuffix', '(default)')}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <ChevronRight className="h-4 w-4 text-muted-foreground" />
              <Select value={compareBranch} onValueChange={setCompareBranch}>
                <SelectTrigger className="w-[200px]">
                  <SelectValue
                    placeholder={t('assets.repository.branches.compareBranch', 'Compare branch')}
                  />
                </SelectTrigger>
                <SelectContent>
                  {branches
                    .filter((b) => b.name !== baseBranch)
                    .map((branch) => (
                      <SelectItem key={branch.id} value={branch.name}>
                        {branch.name}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              <Button
                variant="outline"
                onClick={handleCompare}
                disabled={isComparing || !baseBranch || !compareBranch}
              >
                {isComparing ? <Loader2 className="h-4 w-4 animate-spin me-1" /> : null}
                {t('assets.repository.branches.compare', 'Compare')}
              </Button>
            </div>

            {comparison && (
              <div className="border rounded-lg p-4 space-y-3">
                <div className="flex items-center gap-6 text-sm">
                  <div className="flex items-center gap-2">
                    <Badge variant="destructive">{comparison.new_findings}</Badge>
                    <span>
                      {t('assets.repository.branches.newFindingsIn', 'New findings in')}{' '}
                      <code className="text-xs bg-muted px-1 rounded">
                        {comparison.compare_branch}
                      </code>
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Counter value={comparison.resolved_findings} />
                    <span>
                      {t('assets.repository.branches.resolvedNotIn', 'Resolved (not in')}{' '}
                      <code className="text-xs bg-muted px-1 rounded">
                        {comparison.compare_branch}
                      </code>
                      )
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge variant="secondary">{comparison.common_findings}</Badge>
                    <span>{t('assets.repository.branches.common', 'Common')}</span>
                  </div>
                </div>

                {comparison.new_items && comparison.new_items.length > 0 && (
                  <div>
                    <p className="text-xs font-medium text-muted-foreground mb-2">
                      {t('assets.repository.branches.newIntroduced', 'New findings introduced:')}
                    </p>
                    <div className="space-y-1">
                      {comparison.new_items.slice(0, 10).map((item) => (
                        <div key={item.id} className="flex items-center gap-2 text-xs">
                          <Badge
                            variant={item.severity === 'critical' ? 'destructive' : 'outline'}
                            className="px-1.5 text-cap"
                          >
                            {item.severity}
                          </Badge>
                          <span className="truncate">{item.title}</span>
                          {item.file_path && (
                            <span className="text-muted-foreground truncate max-w-[200px]">
                              {item.file_path}
                            </span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* Branches list */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <GitBranch className="h-4 w-4" />
            {t('assets.repository.branches.all', 'All branches')}
          </CardTitle>
          <CardDescription>
            {t(
              'assets.repository.branches.countIn',
              '{count, plural, one {# branch} other {# branches}} in {name}',
              {
                count: total,
                name: repositoryName,
              }
            )}
            {branches.length < total &&
              `. ${t('assets.repository.branches.firstShown', 'Showing the first {count}.', {
                count: branches.length,
              })}`}
          </CardDescription>
          {branches.length > 0 && !defaultBranchName && (
            <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
              {t('assets.repository.defaultBranch.notKnown', 'Default branch not known')}
              {onSetDefaultBranch && (
                <Button variant="outline" size="sm" onClick={() => onSetDefaultBranch()}>
                  {t('assets.repository.defaultBranch.set', 'Set default branch')}
                </Button>
              )}
            </div>
          )}
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('assets.repository.branches.col.branch', 'Branch')}</TableHead>
                <TableHead>{t('assets.repository.branches.col.status', 'Status')}</TableHead>
                <TableHead>{t('assets.repository.branches.col.findings', 'Findings')}</TableHead>
                <TableHead>
                  {t('assets.repository.branches.col.vsDefault', 'Compared with default')}
                </TableHead>
                <TableHead>{t('assets.repository.branches.col.lastScan', 'Last scan')}</TableHead>
                <TableHead>
                  {t('assets.repository.branches.col.lastCommit', 'Last commit')}
                </TableHead>
                <TableHead></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {branches.map((branch) => (
                <TableRow
                  key={branch.id}
                  className="cursor-pointer"
                  onClick={() => {
                    setSelectedBranch(branch.id)
                    onViewBranchFindings?.(branch.name)
                  }}
                >
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <code className="text-sm bg-muted px-2 py-1 rounded">{branch.name}</code>
                      {branch.is_default && (
                        <Badge variant="secondary" className="text-xs">
                          {t('assets.repository.branches.default', 'default')}
                        </Badge>
                      )}
                      {branch.is_protected && <Lock className="h-3 w-3 text-muted-foreground" />}
                    </div>
                  </TableCell>
                  <TableCell>
                    <BranchStatusBadge status={branch.scan_status} />
                  </TableCell>
                  <TableCell>
                    {branch.scan_status === 'not_scanned' ? (
                      <EmptyCell
                        title={t(
                          'assets.repository.defaultBranch.notScannedYet',
                          '{name} has not been scanned yet.',
                          { name: branch.name }
                        )}
                      />
                    ) : (
                      <div className="flex items-center gap-1">
                        {branch.findings_summary.by_severity.critical > 0 && (
                          <SeverityBadge severity="critical" variant="soft">
                            {branch.findings_summary.by_severity.critical}C
                          </SeverityBadge>
                        )}
                        {branch.findings_summary.by_severity.high > 0 && (
                          <SeverityBadge severity="high" variant="soft">
                            {branch.findings_summary.by_severity.high}H
                          </SeverityBadge>
                        )}
                        <span className="text-sm text-muted-foreground ms-1">
                          (
                          {t('assets.repository.overview.total', '{count} total', {
                            count: branch.findings_summary.total,
                          })}
                          )
                        </span>
                      </div>
                    )}
                  </TableCell>
                  <TableCell>
                    {branch.is_default ? (
                      <span className="text-muted-foreground text-xs">
                        {t('assets.repository.branches.base', 'base')}
                      </span>
                    ) : (
                      <BranchVsDefault
                        total={branch.findings_summary.total}
                        defaultTotal={defaultTotal}
                        comparable={branch.comparable}
                        reason={branch.not_comparable_reason}
                      />
                    )}
                  </TableCell>
                  <TableCell>
                    <span className="text-sm text-muted-foreground">
                      {formatTimeAgo(branch.last_scanned_at || '', t)}
                    </span>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-col gap-0.5">
                      <div className="flex items-center gap-1.5">
                        <code className="text-xs bg-muted px-1 rounded font-mono">
                          {branch.last_commit_sha?.slice(0, 7) || '-'}
                        </code>
                        <span
                          className="text-xs text-muted-foreground truncate max-w-[150px]"
                          title={branch.last_commit_message}
                        >
                          {branch.last_commit_message || ''}
                        </span>
                      </div>
                      <div className="flex items-center gap-2 text-xs text-muted-foreground">
                        {branch.last_commit_author && <span>{branch.last_commit_author}</span>}
                        {branch.last_commit_at && (
                          <span>{commitReported(branch.last_commit_at, t)}</span>
                        )}
                      </div>
                    </div>
                  </TableCell>
                  <TableCell>
                    <DataTableRowActions
                      title={branch.name}
                      label={t('common.rowActions.actionsFor', 'Actions for {name}', {
                        name: branch.name,
                      })}
                      actions={[
                        {
                          label: t('assets.repository.branches.viewFindings', 'View findings'),
                          icon: Eye,
                          onClick: () => onViewBranchFindings?.(branch.name),
                        },
                        ...(onSetDefaultBranch && !branch.is_default
                          ? [
                              {
                                label: t(
                                  'assets.repository.defaultBranch.set',
                                  'Set default branch'
                                ),
                                icon: GitBranch,
                                onClick: () => onSetDefaultBranch(branch.name),
                              },
                            ]
                          : []),
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  )
}

// Findings Tab
function FindingsTab({
  repositoryId,
  branches,
  branchesLoading,
  branchFromUrl,
  onTotalChange,
}: {
  repositoryId: string
  branches: BranchDetail[]
  /** While the list is read a branch is not looked up by name. */
  branchesLoading: boolean
  branchFromUrl?: string
  /** Reports the list's total, so the tab count always equals this header. */
  onTotalChange?: (total: number | null) => void
}) {
  const { t } = useTranslation()
  const severityLabel = useSeverityLabel()
  const router = useRouter()
  const searchParams = useSearchParams()

  // Read filters from URL (shareable)
  const [searchInput, setSearchInput] = useState(searchParams.get('q') || '')
  const debouncedSearch = useSearchQuery(searchInput).term
  const [severityFilter, setSeverityFilter] = useState<string>(
    searchParams.get('severity') || 'all'
  )
  const [statusFilter, setStatusFilter] = useState<string>(searchParams.get('status') || 'all')
  const [scannerFilter, setScannerFilter] = useState<string>(searchParams.get('scanner') || 'all')
  const [branchFilter, setBranchFilter] = useState<string>(
    branchFromUrl || searchParams.get('branch') || 'all'
  )
  // Per-branch occurrence state: all | open | fixed (only applies when a specific
  // branch is selected). 'open' = present on the branch, 'fixed' = resolved there.
  const [branchStatusFilter, setBranchStatusFilter] = useState<string>(
    searchParams.get('branch_status') || 'all'
  )
  const [page, setPage] = useState(Number(searchParams.get('page')) || 1)
  const pageSize = 20

  // Follow the URL when it changes (a branch clicked in the Branches tab), not
  // on every render: the filter would jump back before the URL has followed it.
  const [seenBranch, setSeenBranch] = useState(branchFromUrl)
  if (branchFromUrl !== seenBranch) {
    setSeenBranch(branchFromUrl)
    setBranchFilter(branchFromUrl || 'all')
  }

  // Update URL when filters change
  const handleFilterChange = useCallback(
    (setter: (v: string) => void, key: string, value: string) => {
      setter(value)
      setPage(1)
      // Sync immediately
      const p = new URLSearchParams(window.location.search)
      p.set('tab', 'findings')
      if (value && value !== 'all') p.set(key, value)
      else p.delete(key)
      p.delete('page')
      router.replace(`?${p.toString()}`, { scroll: false })
    },
    [router]
  )

  // The chosen branch: from the list, else asked by name (the list holds up to
  // 100). Until it is known nothing is listed: never the whole repository
  // under the name of one branch.
  const listed = branches.find((b) => b.name === branchFilter)
  const byName = useRepositoryBranchPage(
    repositoryId,
    { exact_name: branchFilter, per_page: '1' },
    branchFilter !== 'all' && !listed && !branchesLoading
  )
  const branchId = listed?.id ?? byName.data?.branches.find((b) => b.name === branchFilter)?.id
  const branchKnown = branchFilter === 'all' || !!branchId

  // Fetch findings from API with server-side filters
  const apiFilters = useMemo(() => {
    const f: Parameters<typeof useFindingsApi>[0] = {
      asset_id: repositoryId,
      out_of_scope: 'include',
      page,
      per_page: pageSize,
    }
    // Branch filter is applied server-side by branch_id. The selector value is a
    // branch name (shareable URL); map it to the branch's id for the API so the
    // results AND the total/pagination reflect the selected branch.
    if (branchFilter !== 'all') {
      if (branchId) {
        f.branch_id = branchId
        if (branchStatusFilter === 'open' || branchStatusFilter === 'fixed') {
          f.branch_status = branchStatusFilter
        }
      }
    }
    if (severityFilter !== 'all')
      f.severities = [severityFilter as 'critical' | 'high' | 'medium' | 'low' | 'info']
    if (statusFilter !== 'all') f.statuses = [statusFilter as FindingStatus]
    if (scannerFilter !== 'all')
      f.sources = [scannerFilter as 'sast' | 'sca' | 'secret' | 'dast' | 'iac' | 'container']
    if (debouncedSearch) f.search = debouncedSearch
    return f
  }, [
    repositoryId,
    page,
    pageSize,
    branchFilter,
    branchStatusFilter,
    branchId,
    severityFilter,
    statusFilter,
    scannerFilter,
    debouncedSearch,
  ])

  const {
    data: findingsData,
    error: findingsError,
    mutate: mutateFindings,
  } = useFindingsApi(apiFilters, { enabled: branchKnown })
  const showAllBranches = (
    <Button
      variant="outline"
      size="sm"
      onClick={() => handleFilterChange(setBranchFilter, 'branch', 'all')}
    >
      {t('assets.repository.findings.showAllBranches', 'Show all branches')}
    </Button>
  )

  const findings: FindingDetail[] = useMemo(() => {
    if (!findingsData?.data) return []
    return findingsData.data.map(mapApiFindingToDetail)
  }, [findingsData])

  const total = findingsData?.total ?? 0
  const totalPages = findingsData?.total_pages ?? 0

  useEffect(() => {
    onTotalChange?.(findingsData ? total : null)
    return () => onTotalChange?.(null)
  }, [onTotalChange, findingsData, total])

  // Findings are already filtered server-side (including by branch_id), so the
  // table renders them directly — no client-side branch filter that would only
  // see the current page and desync from `total`.
  const filteredFindings = findings

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-3">
            <CardTitle className="flex items-center gap-2 shrink-0">
              <Shield className="h-4 w-4" />
              {t('assets.repository.findings.title', 'Findings')}
              {findingsData && (
                <Badge variant="secondary" className="ms-1">
                  {total}
                </Badge>
              )}
            </CardTitle>
          </div>
          <ListToolbar
            className="mt-3"
            search={{
              value: searchInput,
              onChange: setSearchInput,
              placeholder: t('assets.repository.findingsSearch.placeholder', 'Search findings…'),
              label: t('assets.repository.findingsSearch.label', 'Search findings'),
            }}
            start={
              <>
                <FilterSelect
                  label={t('assets.repository.findings.severity', 'Severity')}
                  value={severityFilter}
                  allValue="all"
                  onChange={(v) => handleFilterChange(setSeverityFilter, 'severity', v)}
                  options={SEVERITY_LEVELS.map((s) => ({ value: s, label: severityLabel(s) }))}
                />
                <FilterSelect
                  label={t('assets.repository.findings.status', 'Status')}
                  value={statusFilter}
                  allValue="all"
                  onChange={(v) => handleFilterChange(setStatusFilter, 'status', v)}
                  options={[
                    {
                      value: 'new',
                      label: t('assets.repository.findings.statusOption.new', 'New'),
                    },
                    {
                      value: 'confirmed',
                      label: t('assets.repository.findings.statusOption.confirmed', 'Confirmed'),
                    },
                    {
                      value: 'in_progress',
                      label: t(
                        'assets.repository.findings.statusOption.in_progress',
                        'In progress'
                      ),
                    },
                    {
                      value: 'fix_applied',
                      label: t(
                        'assets.repository.findings.statusOption.fix_applied',
                        'Fix applied'
                      ),
                    },
                    {
                      value: 'resolved',
                      label: t('assets.repository.findings.statusOption.resolved', 'Resolved'),
                    },
                    {
                      value: 'false_positive',
                      label: t(
                        'assets.repository.findings.statusOption.false_positive',
                        'False positive'
                      ),
                    },
                  ]}
                />
                <FilterSelect
                  label={t('assets.repository.findings.scanner', 'Scanner')}
                  value={scannerFilter}
                  allValue="all"
                  onChange={(v) => handleFilterChange(setScannerFilter, 'scanner', v)}
                  options={[
                    { value: 'sast', label: 'SAST' }, // i18n-ok: scanner acronym
                    { value: 'sca', label: 'SCA' }, // i18n-ok: scanner acronym
                    {
                      value: 'secret',
                      label: t('assets.repository.findings.scannerOption.secret', 'Secret'),
                    },
                    { value: 'iac', label: 'IaC' }, // i18n-ok: scanner acronym
                    {
                      value: 'container',
                      label: t('assets.repository.findings.scannerOption.container', 'Container'),
                    },
                  ]}
                />
                {branches.length > 0 && (
                  <FilterSelect
                    label={t('assets.repository.findings.branch', 'Branch')}
                    value={branchFilter}
                    allValue="all"
                    onChange={(v) => handleFilterChange(setBranchFilter, 'branch', v)}
                    options={branches.map((b) => ({ value: b.name, label: b.name }))}
                  />
                )}
                {branchFilter !== 'all' && (
                  <FilterSelect
                    label={t('assets.repository.findings.onBranch', 'On branch')}
                    value={branchStatusFilter}
                    allValue="all"
                    onChange={(v) => handleFilterChange(setBranchStatusFilter, 'branch_status', v)}
                    options={[
                      {
                        value: 'open',
                        label: t('assets.repository.findings.openOnBranch', 'Open on branch'),
                      },
                      {
                        value: 'fixed',
                        label: t('assets.repository.findings.fixedOnBranch', 'Fixed on branch'),
                      },
                    ]}
                  />
                )}
              </>
            }
          />
        </CardHeader>
        <CardContent>
          <div className="space-y-3">
            {filteredFindings.map((finding) => (
              <div
                key={finding.id}
                className="p-4 rounded-lg border hover:bg-muted/50 cursor-pointer transition-colors"
                onClick={() => router.push(`/findings/${finding.id}`)}
              >
                <div className={cn(FINDING_ROW, 'sm:items-start')}>
                  <div className="shrink-0 sm:mt-1">
                    <SeverityCountBadge severity={finding.severity} />
                  </div>
                  <div className={FINDING_ROW_TEXT}>
                    {/* Title leads; the raw UUID is dropped from the row (it's
                        machine noise — the row is clickable to the detail page). */}
                    <h4 className="font-medium leading-snug">{finding.title}</h4>
                    {descriptionAddsInfo(finding.title, finding.description) && (
                      <p className="mt-1 line-clamp-2 text-sm text-muted-foreground">
                        {finding.description}
                      </p>
                    )}
                    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                      <Badge variant="outline" className="text-xs">
                        {t(
                          `findings.source.${finding.scanner_type}`,
                          SCANNER_TYPE_LABELS[finding.scanner_type]
                        )}
                      </Badge>
                      {/* Only surface triage when it needs action; "Triaged" is
                          the normal state and just adds noise on every row. */}
                      {finding.triage_status !== 'triaged' && (
                        <TriageStatusBadge status={finding.triage_status} />
                      )}
                      {finding.file_path && (
                        <span className="flex items-center gap-1">
                          <FileCode className="h-3 w-3" />
                          {finding.file_path}
                          {finding.line_start ? `:${finding.line_start}` : ''}
                        </span>
                      )}
                      {finding.branches.length > 0 && (
                        <span
                          className="flex items-center gap-1"
                          title={finding.branches.join(', ')}
                        >
                          <GitBranch className="h-3 w-3" />
                          {finding.branches.map((b) => (
                            <code key={b} className="bg-muted px-1 rounded text-[10px]">
                              {b}
                            </code>
                          ))}
                        </span>
                      )}
                      {finding.cwe_ids && finding.cwe_ids.length > 0 && (
                        <span className="flex items-center gap-1">
                          <Shield className="h-3 w-3" />
                          {finding.cwe_ids[0]}
                        </span>
                      )}
                      <span className="flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {t('assets.repository.findings.firstSeen', 'First seen: {time}', {
                          time: formatTimeAgo(finding.first_detected_at, t),
                        })}
                      </span>
                    </div>
                  </div>
                  <div className={cn(FINDING_ROW_BADGES, 'sm:flex-col sm:items-end')}>
                    <FindingStatusBadge status={finding.status} />
                    <SLAStatusBadge
                      status={finding.sla_status}
                      daysRemaining={finding.sla_days_remaining}
                    />
                    {finding.assigned_to_name && (
                      <div className="flex items-center gap-1.5">
                        <Avatar className="h-5 w-5">
                          <AvatarImage src={safeAvatarSrc(finding.assigned_to_avatar)} />
                          <AvatarFallback className="text-xs">
                            {initials(finding.assigned_to_name)}
                          </AvatarFallback>
                        </Avatar>
                        <span className="text-xs text-muted-foreground">
                          {finding.assigned_to_name}
                        </span>
                      </div>
                    )}
                    {finding.comments_count > 0 && (
                      <span className="flex items-center gap-1 text-xs text-muted-foreground">
                        <MessageSquare className="h-3 w-3" />
                        {finding.comments_count}
                      </span>
                    )}
                  </div>
                </div>
              </div>
            ))}
            {/* An empty list says "none" only when the server answered it for this branch. */}
            {!branchKnown && byName.error ? (
              <>
                <ErrorState
                  title={t('assets.repository.findings.branchRead', 'the branch {name}', {
                    name: branchFilter,
                  })}
                  error={byName.error}
                  onRetry={() => void byName.mutate()}
                />
                {showAllBranches}
              </>
            ) : !branchKnown && byName.data ? (
              <EmptyState
                card={false}
                icon={GitBranch}
                title={t(
                  'assets.repository.findings.noSuchBranch',
                  'This repository has no branch {name}',
                  { name: branchFilter }
                )}
                action={showAllBranches}
              />
            ) : findingsData ? (
              filteredFindings.length === 0 && (
                <EmptyState
                  card={false}
                  icon={Shield}
                  title={t('assets.repository.findings.noMatch', 'No findings match your filters')}
                />
              )
            ) : findingsError ? (
              <ErrorState
                title={t('assets.repository.findings.title', 'Findings')}
                error={findingsError}
                onRetry={() => void mutateFindings()}
              />
            ) : (
              <div className="space-y-3" data-testid="findings-loading">
                {Array.from({ length: 3 }).map((_, i) => (
                  <Skeleton key={i} className="h-24 w-full rounded-lg" />
                ))}
              </div>
            )}
          </div>

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between border-t pt-4 mt-4">
              <span className="text-xs text-muted-foreground">
                {t(
                  'assets.repository.findings.pageOf',
                  'Page {page} of {totalPages} ({total} total)',
                  {
                    page,
                    totalPages,
                    total,
                  }
                )}
              </span>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page <= 1}
                >
                  {t('assets.repository.findings.previous', 'Previous')}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  disabled={page >= totalPages}
                >
                  {t('assets.repository.findings.next', 'Next')}
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

// Settings Tab
function SettingsTab({
  repository,
  onDelete,
  onArchived,
}: {
  repository: Repository
  onDelete?: () => void
  /** Re-reads the repository after it was archived or restored. */
  onArchived?: () => void
}) {
  const { t } = useTranslation()
  const archive = useArchiveAssets({ selected: [repository], onDone: onArchived })
  const archived = repository.status === 'archived'

  return (
    <div className="space-y-6">
      {/* CI runs and what they scanned */}
      <CIRepositorySummaryCard repositoryAssetId={repository.id} />

      {/* SLA policy in force for this repository (read from the API, not a mock) */}
      <AssetSlaPolicyCard assetId={repository.id} />

      <Can permission={[Permission.AssetsWrite, Permission.AssetsDelete]}>
        <DangerZone>
          <Can permission={Permission.AssetsWrite}>
            <DangerZoneItem
              title={t('assets.repository.settings.archiveTitle', 'Archive repository')}
              description={
                archived
                  ? t(
                      'assets.repository.settings.archived',
                      'This repository is archived. Restore it from the inventory.'
                    )
                  : t(
                      'assets.repository.settings.archiveDescription',
                      'Archive this repository. It can be restored later.'
                    )
              }
              action={
                <Button
                  variant="outline"
                  size="sm"
                  disabled={archived || archive.busy}
                  onClick={() => void archive.run()}
                >
                  {archive.label}
                </Button>
              }
            />
          </Can>
          <Can permission={Permission.AssetsDelete}>
            <DangerZoneItem
              title={t('assets.repository.danger.deleteTitle', 'Delete repository')}
              description={t(
                'assets.repository.danger.deleteDesc',
                'Remove this repository from the inventory. It leaves its groups, owners and scope. A repository with findings is not deleted, so the finding history is kept.'
              )}
              action={
                <Button variant="destructive" size="sm" onClick={onDelete} disabled={!onDelete}>
                  {t('assets.repository.danger.deleteButton', 'Delete repository')}
                </Button>
              }
            />
          </Can>
        </DangerZone>
      </Can>
    </div>
  )
}

// ============================================
// Loading Skeleton Component
// ============================================

function DetailPageSkeleton() {
  return (
    <>
      <Main>
        <div className="mb-6">
          <Skeleton className="h-9 w-40 mb-4" />
          <div className="flex items-start gap-4">
            <Skeleton className="h-14 w-14 rounded-xl" />
            <div className="flex-1">
              <div className="flex items-center gap-3 mb-2">
                <Skeleton className="h-8 w-64" />
                <Skeleton className="h-5 w-16" />
                <Skeleton className="h-5 w-16" />
              </div>
              <Skeleton className="h-4 w-96 mb-2" />
              <div className="flex gap-4">
                <Skeleton className="h-4 w-20" />
                <Skeleton className="h-4 w-20" />
                <Skeleton className="h-4 w-32" />
              </div>
            </div>
            <div className="flex gap-2">
              <Skeleton className="h-9 w-24" />
              <Skeleton className="h-9 w-20" />
              <Skeleton className="h-9 w-24" />
            </div>
          </div>
        </div>

        <Skeleton className="h-10 w-[500px] mb-6" />

        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5 mb-6">
          {[...Array(5)].map((_, i) => (
            <Card key={i}>
              <CardHeader className="pb-2">
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-9 w-16 mt-2" />
              </CardHeader>
              <CardContent className="pt-0">
                <Skeleton className="h-3 w-20" />
              </CardContent>
            </Card>
          ))}
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <Skeleton className="h-5 w-32" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-32 w-full" />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <Skeleton className="h-5 w-32" />
            </CardHeader>
            <CardContent>
              <Skeleton className="h-32 w-full" />
            </CardContent>
          </Card>
        </div>
      </Main>
    </>
  )
}

// ============================================
// Main Page Component
// ============================================

/**
 * The repository workspace, shown at /assets/{id} for a repository asset:
 * overview, branches (compare), findings by branch and scanner, and scan
 * settings.
 */
export function RepositoryWorkspace({ repositoryId }: { repositoryId: string }) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const router = useRouter()

  // Reactive URL params for shareable links
  const searchParams = useSearchParams()
  const urlTab = searchParams.get('tab') as DetailTab | null
  const urlBranch = searchParams.get('branch')

  // The Branches tab belongs to the `branches` module (Phase-3 gated). When the
  // tenant has it disabled its endpoint 403s, so we must not show the tab nor
  // fetch it. Fail-open when the API reports no module list.
  const branchesEnabled = useModuleEnabled('branches')
  const isTabEnabled = useCallback(
    // Activity is not a tab any more: `?tab=activity` lands on Overview and
    // opens the activity panel there.
    (tab: DetailTab) => tab !== 'activity' && (tab !== 'branches' || branchesEnabled),
    [branchesEnabled]
  )

  const [activeTab, setActiveTabState] = useState<DetailTab>(
    urlTab && urlTab !== 'activity' ? urlTab : 'overview'
  )
  // Sync tab state when URL changes (e.g. from branch click), ignoring tabs
  // whose module is disabled.
  if (urlTab && urlTab !== activeTab && isTabEnabled(urlTab)) {
    setActiveTabState(urlTab)
  }
  // If the active tab's module got disabled, fall back to a safe default tab.
  if (!isTabEnabled(activeTab)) {
    setActiveTabState('overview')
  }
  const setActiveTab = useCallback(
    (tab: DetailTab) => {
      setActiveTabState(tab)
      const p = new URLSearchParams(searchParams.toString())
      p.set('tab', tab)
      router.replace(`?${p.toString()}`, { scroll: false })
    },
    [searchParams, router]
  )

  const [isSyncing, setIsSyncing] = useState(false)
  const [isDeleting, setIsDeleting] = useState(false)
  const [showDeleteDialog, setShowDeleteDialog] = useState(false)
  const [showDefaultBranch, setShowDefaultBranch] = useState(false)
  // The branch "Set default branch" was opened for, if any.
  const [defaultBranchFor, setDefaultBranchFor] = useState<string>()
  const askDefaultBranch = (name?: string) => {
    setDefaultBranchFor(name)
    setShowDefaultBranch(true)
  }

  // Fetch repository data from API
  const {
    data: repositoryData,
    error: repoError,
    isLoading: repoLoading,
    mutate: mutateRepo,
  } = useRepository(repositoryId)

  // Fetch branches from API — skipped entirely when the `branches` module is
  // disabled (endpoint would 403 MODULE_NOT_ENABLED).
  const branchFigures = useBranchFigures(repositoryId, !!repositoryData && branchesEnabled)
  const branchList = branchFigures.list
  const branchesData = branchList.data?.branches

  // Transform API response to RepositoryView
  const repository = useMemo(() => {
    if (!repositoryData) return null
    return transformToRepositoryView(repositoryData as unknown as ApiAssetResponse)
  }, [repositoryData])

  // How many findings and branches the repository has: the server's totals.
  const { data: findingsData } = useFindingsApi(
    { asset_id: repositoryId, out_of_scope: 'include', per_page: 1 },
    { enabled: !!repositoryData }
  )
  // A repository without details of its own has the date on its branches only.
  const lastScan = [repository?.last_scanned_at, branchFigures.lastScannedAt]
    .filter((at): at is string => !!at)
    .sort((a, b) => Date.parse(b) - Date.parse(a))[0]

  // The findings tab count is the list's total (not the loaded page): the
  // open Findings tab reports its own total (filters and branch included);
  // otherwise this page's unfiltered total is used.
  const [tabFindingsTotal, setTabFindingsTotal] = useState<number | null>(null)
  const findingsTabCount = tabFindingsTotal ?? findingsData?.total

  // Map API branches to local BranchDetail shape
  const branches: BranchDetail[] = useMemo(() => {
    if (!branchesData) return []
    // The repository names its default branch: one, the same everywhere.
    return branchesData.map((b) => ({
      ...mapBranchToDetail(b),
      is_default: b.name === repository?.default_branch,
    }))
  }, [branchesData, repository?.default_branch])

  // Action handlers
  const handleSync = useCallback(async () => {
    if (!repository) return
    const syncFailed = t('assets.repository.syncFailed', 'Could not sync the repository')
    setIsSyncing(true)
    try {
      const response = await csrfFetch(`/api/v1/assets/${repository.id}/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      })
      if (!response.ok) {
        throw new Error(syncFailed)
      }
      toast.success(t('assets.repository.syncStarted', 'Repository sync started'))
      mutateRepo()
    } catch (error) {
      toast.error(getErrorMessage(error, syncFailed))
    } finally {
      setIsSyncing(false)
    }
  }, [repository, mutateRepo, t])

  const handleDelete = useCallback(async () => {
    if (!repository) return
    setShowDeleteDialog(false)
    setIsDeleting(true)
    // Refused when the repository has findings: the toast offers Archive.
    const result = await deleteAssetSafely(repository.id, repository.name, () => mutateRepo(), t)
    if (result === 'deleted') {
      router.push('/assets?types=repository')
      return
    }
    setIsDeleting(false)
  }, [repository, router, mutateRepo, t])

  // Loading state
  if (repoLoading) {
    return <DetailPageSkeleton />
  }

  // Error state
  if (repoError) {
    return (
      <div className="flex h-screen items-center justify-center">
        <div className="text-center">
          <AlertTriangle className="h-12 w-12 mx-auto mb-4 text-destructive" />
          <h2 className="mb-2 text-section">
            {t('assets.repository.error.loadTitle', 'Error loading repository')}
          </h2>
          <p className="text-muted-foreground mb-4">
            {repoError.message ||
              t('assets.repository.error.loadFailed', 'Could not load repository data. Try again.')}
          </p>
          <div className="flex gap-2 justify-center">
            <Button variant="outline" onClick={() => mutateRepo()}>
              <RefreshCw className="h-4 w-4" />
              {t('assets.repository.error.retry', 'Retry')}
            </Button>
            <Button onClick={() => router.push('/assets?types=repository')}>
              <ArrowLeft className="h-4 w-4" />
              {t('assets.repository.error.back', 'Back to repositories')}
            </Button>
          </div>
        </div>
      </div>
    )
  }

  // Not found state
  if (!repository) {
    return (
      <div className="flex h-screen items-center justify-center">
        <div className="text-center">
          <h2 className="mb-2 text-section">
            {t('assets.repository.notFound.title', 'Repository not found')}
          </h2>
          <p className="text-muted-foreground mb-4">
            {t(
              'assets.repository.notFound.description',
              "The repository you're looking for doesn't exist."
            )}
          </p>
          <Button onClick={() => router.push('/assets?types=repository')}>
            <ArrowLeft className="h-4 w-4" />
            {t('assets.repository.error.back', 'Back to repositories')}
          </Button>
        </div>
      </div>
    )
  }

  return (
    <>
      <Main>
        {/* Repository Header */}
        <div className="mb-6">
          {/* Repository Header: wraps like PageHeader, so the actions move to
              their own row on narrow screens instead of running off it. */}
          <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-3">
            <div className="flex min-w-0 flex-1 basis-72 items-start gap-4">
              <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-primary/20 via-primary/10 to-transparent border">
                <ProviderIcon provider={repository.scm_provider} className="h-7 w-7" />
              </div>
              <div className="min-w-0">
                <div className="mb-1 flex flex-wrap items-center gap-x-3 gap-y-1">
                  <h1 className="min-w-0 text-page break-words">
                    <BreakText>{repository.name}</BreakText>
                  </h1>
                  <Tag variant="plain" label={scmProviderLabel(repository.scm_provider)} />
                  <Badge variant={repository.status === 'active' ? 'outline' : 'secondary'}>
                    {t(
                      `labels.status.${repository.status}`,
                      STATUS_LABELS[repository.status] ?? repository.status
                    )}
                  </Badge>
                </div>
                {/* No placeholder for a missing description: the header says nothing then. */}
                {repository.description && (
                  <p className="text-muted-foreground mb-2">{repository.description}</p>
                )}
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted-foreground">
                  {repository.visibility && (
                    <span className="flex items-center gap-1">
                      {repository.visibility === 'public' ? (
                        <Globe className="h-3.5 w-3.5" />
                      ) : (
                        <Lock className="h-3.5 w-3.5" />
                      )}
                      {t(
                        `repositories.visibility.${repository.visibility}`,
                        VISIBILITY_LABELS[repository.visibility] ?? repository.visibility
                      )}
                    </span>
                  )}
                  <span className="flex items-center gap-1">
                    <GitBranch className="h-3.5 w-3.5" />
                    {repository.default_branch ||
                      t('assets.repository.defaultBranch.notKnown', 'Default branch not known')}
                  </span>
                  {repository.primary_language && (
                    <Badge variant="secondary" className="text-xs">
                      {repository.primary_language}
                    </Badge>
                  )}
                  {(lastScan || branchFigures.lastScanKnown || !branchesEnabled) && (
                    <span className="flex items-center gap-1">
                      <Clock className="h-3.5 w-3.5" />
                      {t('assets.repository.lastScan', 'Last scan: {time}', {
                        time: lastScan
                          ? formatTimeAgo(lastScan, t)
                          : t('assets.repository.time.never', 'Never'),
                      })}
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Actions */}
            <div className="flex max-w-full flex-wrap items-center gap-2">
              {repository.repository?.webUrl && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    window.open(
                      sanitizeExternalUrl(repository.repository?.webUrl ?? ''),
                      '_blank',
                      'noopener,noreferrer'
                    )
                  }
                >
                  <ExternalLink className="h-4 w-4" />
                  {t('assets.repository.header.openIn', 'Open in {provider}', {
                    provider: scmProviderLabel(repository.scm_provider),
                  })}
                </Button>
              )}
              <Button variant="outline" size="sm" onClick={handleSync} disabled={isSyncing}>
                {isSyncing ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <RefreshCw className="h-4 w-4" />
                )}
                {isSyncing
                  ? t('assets.repository.header.syncing', 'Syncing...')
                  : t('assets.repository.header.sync', 'Sync')}
              </Button>
              <ActionMenu
                title={repository.name}
                label={t('common.rowActions.actionsFor', 'Actions for {name}', {
                  name: repository.name,
                })}
                items={[
                  {
                    id: 'copy-url',
                    label: t('assets.repository.menu.copyUrl', 'Copy URL'),
                    icon: Copy,
                    onSelect: async () => {
                      const url = repository.repository?.webUrl || window.location.href
                      const ok = await copyToClipboard(url)
                      if (ok) toast.success(t('assets.repository.menu.urlCopied', 'URL copied'))
                      else toast.error(t('common.copyFailed', 'Could not copy'))
                    },
                  },
                  ...(can(Permission.AssetsWrite) && branches.length > 0
                    ? [
                        {
                          id: 'default-branch',
                          label: t('assets.repository.defaultBranch.set', 'Set default branch'),
                          icon: GitBranch,
                          onSelect: () => askDefaultBranch(),
                        },
                      ]
                    : []),
                  ...(can(Permission.AssetsDelete)
                    ? [
                        {
                          id: 'delete',
                          label: t('assets.repository.danger.deleteTitle', 'Delete repository'),
                          icon: Trash2,
                          destructive: true,
                          onSelect: () => setShowDeleteDialog(true),
                        },
                      ]
                    : []),
                ]}
                trigger={
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    disabled={isDeleting}
                    aria-label={t('common.rowActions.actionsFor', 'Actions for {name}', {
                      name: repository.name,
                    })}
                  >
                    {isDeleting ? (
                      <Loader2 className="h-4 w-4 animate-spin" />
                    ) : (
                      <MoreHorizontal className="h-4 w-4" />
                    )}
                  </Button>
                }
              />

              <AssetDeleteDialogShared
                open={showDeleteDialog}
                onOpenChange={setShowDeleteDialog}
                assetName={repository.name}
                typeName={t('assets.repository.typeName', 'repository')}
                onConfirm={handleDelete}
              />
              <SetDefaultBranchDialog
                open={showDefaultBranch}
                onOpenChange={setShowDefaultBranch}
                repositoryId={repositoryId}
                defaultBranch={repository.default_branch}
                initialName={defaultBranchFor}
                onDone={() => {
                  branchFigures.refresh()
                  void mutateRepo()
                }}
              />
            </div>
          </div>
        </div>

        <DefaultBranchNotice
          repositoryId={repositoryId}
          defaultBranch={repository.default_branch}
          hostDefaultBranch={repository.host_default_branch}
          canChange={can(Permission.AssetsWrite)}
          onAsk={askDefaultBranch}
          onDone={() => {
            branchFigures.refresh()
            void mutateRepo()
          }}
        />

        {/* Tabs */}
        <Tabs
          value={activeTab}
          onValueChange={(v) => {
            setActiveTab(v as DetailTab)
          }}
        >
          <TabsList className="mb-6">
            <TabsTrigger value="overview" className="gap-2">
              <Layers className="h-4 w-4" />
              {t('assets.repository.tab.overview', 'Overview')}
            </TabsTrigger>
            {branchesEnabled && (
              <TabsTrigger value="branches" className="gap-2">
                <GitBranch className="h-4 w-4" />
                {t('assets.repository.overview.branches', 'Branches')}
                <TabsCount value={branchList.data?.total} />
              </TabsTrigger>
            )}
            <TabsTrigger value="findings" className="gap-2">
              <Shield className="h-4 w-4" />
              {t('assets.repository.findings.title', 'Findings')}
              <TabsCount value={findingsTabCount} />
            </TabsTrigger>
            <TabsTrigger value="settings" className="gap-2">
              <Settings className="h-4 w-4" />
              {t('assets.repository.tab.settings', 'Settings')}
            </TabsTrigger>
          </TabsList>

          <TabsContent value="overview">
            <RepositoryOverview
              id={repository.id}
              name={repository.name}
              riskScore={repository.risk_score}
              riskScan={assetRiskScan({
                lastScan: lastScan ? { at: lastScan } : repository.lastScan,
                findingCount: repository.findingCount,
              })}
              defaultBranch={repository.default_branch}
              lastScannedAt={lastScan}
              branchesEnabled={branchesEnabled}
              onOpenBranches={() => setActiveTab('branches')}
            />
          </TabsContent>

          <TabsContent value="branches">
            {!branchList.data && !branchList.error ? (
              <Skeleton className="h-64 w-full rounded-lg" data-testid="branches-loading" />
            ) : !branchList.data ? (
              <ErrorState
                title={t('assets.repository.overview.branches', 'Branches')}
                error={branchList.error}
                onRetry={() => void branchList.mutate()}
              />
            ) : (
              branchesEnabled && (
                <BranchesTab
                  branches={branches}
                  total={branchList.data.total}
                  repositoryName={repository.name}
                  repositoryId={repositoryId}
                  defaultBranchName={repository.default_branch}
                  onSetDefaultBranch={can(Permission.AssetsWrite) ? askDefaultBranch : undefined}
                  onViewBranchFindings={(branchName) => {
                    setActiveTab('findings')
                    // Branch filter will be picked up by FindingsTab
                    const params = new URLSearchParams(window.location.search)
                    params.set('tab', 'findings')
                    params.set('branch', branchName)
                    router.replace(`?${params.toString()}`, { scroll: false })
                  }}
                />
              )
            )}
          </TabsContent>

          <TabsContent value="findings">
            <FindingsTab
              repositoryId={repositoryId}
              branches={branches}
              branchesLoading={branchList.isLoading}
              branchFromUrl={urlBranch || undefined}
              onTotalChange={setTabFindingsTotal}
            />
          </TabsContent>

          <TabsContent value="settings">
            <SettingsTab
              repository={repository}
              onDelete={() => setShowDeleteDialog(true)}
              onArchived={() => void mutateRepo()}
            />
          </TabsContent>
        </Tabs>
      </Main>
    </>
  )
}
