'use client'

import { assetRiskScan, groupRiskScan } from '@/features/shared/lib/risk-scan'
import { useNeverScanned } from '@/features/shared/api/use-never-scanned'
import { AssetStatusBadge } from '@/features/asset-lifecycle/components/asset-status-badge'
import { ClampedText, DESCRIPTION_LINES } from '@/features/shared/components/clamped-text'
import { SEVERITY_PROGRESS_COLORS } from '@/lib/severity-colors'
import { use, useState, useMemo, useCallback } from 'react'
import NextLink from '@/components/link'
import { useRouter } from 'next/navigation'
import { replaceUrlSearch, useUrlParams } from '@/hooks/use-url-param'
import { Main, useBreadcrumbTitle } from '@/components/layout'
import type { ColumnDef } from '@tanstack/react-table'
import {
  PageHeader,
  RiskScoreBadge,
  MetricStrip,
  MetaLine,
  MetaItem,
  SeverityBadge,
  EmptyState,
  DataTable,
  DataTableColumnHeader,
  ErrorState,
  PageStack,
} from '@/features/shared'
import { copyToClipboard } from '@/lib/clipboard'
import { cn } from '@/lib/utils'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { CriticalityBadge } from '@/features/assets/components/classification-badges'
import type { Criticality } from '@/features/assets/types'
import { Button } from '@/components/ui/button'
import { IconButton } from '@/components/ui/icon-button'
import { Badge } from '@/components/ui/badge'
import { FindingStatusBadge } from '@/features/findings/components/finding-status-badge'
import type { FindingStatus } from '@/features/findings/types'
import { Progress } from '@/components/ui/progress'
import { Skeleton } from '@/components/ui/skeleton'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog, ConfirmSample } from '@/components/confirm-dialog'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { Tabs, TabsContent, TabsList, TabsTrigger, TabsCount } from '@/components/ui/tabs'
import { GroupHistoryPanel } from '@/features/asset-groups/components/members/group-history-panel'
import { RuleStatusNote } from '@/features/asset-groups/components/members/rule-status-note'
import { Separator } from '@/components/ui/separator'
import { Checkbox } from '@/components/ui/checkbox'
import { toast } from 'sonner'
import {
  ArrowLeft,
  FolderKanban,
  Pencil,
  Trash2,
  Plus,
  MoreHorizontal,
  ExternalLink,
  Globe,
  Server,
  Database,
  Cloud,
  GitBranch,
  Download,
  X,
  Link,
  Eye,
  Building2,
  User,
  Mail,
  Tags,
  Package,
  Radar,
} from 'lucide-react'
import { newScanHref } from '@/lib/context-link'
import {
  useAssetGroup,
  useGroupAssets,
  useGroupFindings,
  useUpdateAssetGroup,
  useDeleteAssetGroup,
  useRemoveAssetsFromGroup,
  useAddAssetsToGroup,
  EditGroupDialog,
  type EditGroupFormData,
  AddAssetsDialog,
  type AddAssetsSubmitData,
  type GroupAsset,
  type GroupFinding,
} from '@/features/asset-groups'
import { useGroupBreakdownApi } from '@/features/asset-groups/api'
import { groupMemberHref } from '@/features/asset-groups/lib/member-link'
import { useCsvExport, type ExportFieldConfig } from '@/hooks/use-csv-export'
import { OpenFindingsCell } from '@/features/assets/components/service-cells'
import { SEVERITY_LEVELS, normalizeSeverity, type SeverityLevel } from '@/lib/severity'
import { useTranslation } from '@/context/i18n-provider'
import { useAssetTypeRegistry } from '@/features/asset-types/api/use-asset-type-registry'
import { confirmName } from '@/lib/confirm-name'
import { shareableLink } from '@/lib/org-link'
import { formatDate, formatNumber } from '@/lib/app-locale'

/** Most severe first when sorted descending. */
const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }

const assetTypeIcons: Record<string, React.ReactNode> = {
  domain: <Globe className="h-4 w-4" />,
  subdomain: <Globe className="h-4 w-4" />,
  ip_address: <Globe className="h-4 w-4" />,
  application: <Globe className="h-4 w-4" />,
  website: <Globe className="h-4 w-4" />,
  api: <Server className="h-4 w-4" />,
  host: <Server className="h-4 w-4" />,
  cloud: <Cloud className="h-4 w-4" />,
  project: <GitBranch className="h-4 w-4" />,
  repository: <GitBranch className="h-4 w-4" />, // @deprecated
  database: <Database className="h-4 w-4" />,
}

interface PageProps {
  params: Promise<{ id: string }>
}

type Translate = ReturnType<typeof useTranslation>['t']

function groupAssetExportFields(t: Translate): ExportFieldConfig<GroupAsset>[] {
  return [
    { header: t('assetGroups.csv.name', 'Name'), accessor: (a) => a.name },
    { header: t('assetGroups.detail.csv.type', 'Type'), accessor: (a) => a.type },
    { header: t('assetGroups.detail.csv.status', 'Status'), accessor: (a) => a.status },
    { header: t('assetGroups.csv.riskScore', 'Risk score'), accessor: (a) => a.riskScore ?? '' },
    { header: t('assetGroups.csv.findings', 'Findings'), accessor: (a) => a.findingCount ?? 0 },
    {
      header: t('assetGroups.detail.csv.lastSeen', 'Last seen'),
      accessor: (a) => a.lastSeen ?? '',
    },
  ]
}

export default function AssetGroupDetailPage({ params }: PageProps) {
  return <AssetGroupDetailContent params={params} />
}

/**
 * A card whose counts are not here: loading, or the read failed. Neither may
 * read as "none" or zero.
 */
function BreakdownUnknown({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  const { t } = useTranslation()
  if (error) {
    return (
      <ErrorState
        title={t('assetGroups.detail.countsErrorTitle', 'these counts')}
        error={error}
        onRetry={onRetry}
      />
    )
  }
  return (
    <div role="status" aria-label={t('common.loading', 'Loading')} className="space-y-3">
      <Skeleton className="h-8 w-full" />
      <Skeleton className="h-8 w-full" />
      <Skeleton className="h-8 w-full" />
    </div>
  )
}

function AssetGroupDetailContent({ params }: PageProps) {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const { id } = use(params)
  const router = useRouter()

  // Data fetching with hooks
  const {
    data: loadedGroup,
    isLoading: groupLoading,
    error: groupError,
    mutate: refreshLoadedGroup,
  } = useAssetGroup(id)
  const loadedRows = useMemo(() => (loadedGroup ? [loadedGroup] : []), [loadedGroup])
  const scans = useNeverScanned('asset-groups', loadedRows, id)
  const group = scans.rows[0] ?? null
  const refreshGroup = () => {
    refreshLoadedGroup()
    scans.refresh()
  }
  useBreadcrumbTitle(group?.name)
  // One page of 100 (the API default is 20). A larger group is said to be
  // partial wherever its rows are counted (see `partialNote`).
  const {
    data: assets,
    isLoading: assetsLoading,
    mutate: mutateAssets,
  } = useGroupAssets(id, { per_page: 100 })
  const {
    data: findings,
    total: findingsTotal,
    isLoading: findingsLoading,
  } = useGroupFindings(id, 1, 100)

  const {
    data: breakdown,
    error: breakdownError,
    mutate: refreshBreakdown,
  } = useGroupBreakdownApi(id)

  // Mutations
  const { trigger: updateGroup, isMutating: isUpdating } = useUpdateAssetGroup(id)
  const { trigger: deleteGroup, isMutating: isDeleting } = useDeleteAssetGroup(id)
  const { trigger: removeAssets, isMutating: isRemovingAssets } = useRemoveAssetsFromGroup(id)
  const { trigger: addAssets, isMutating: isAddingAssets } = useAddAssetsToGroup(id)

  // URL Search Params for tab sync
  const searchParams = useUrlParams()

  // Use URL as source of truth for active tab
  const activeTab = searchParams.get('tab') || 'overview'

  // Update URL when tab changes
  const handleTabChange = useCallback(
    (tab: string) => {
      const params = new URLSearchParams(searchParams.toString())
      if (tab === 'overview') {
        params.delete('tab')
      } else {
        params.set('tab', tab)
      }
      replaceUrlSearch(params)
    },
    [searchParams]
  )
  // The assets table owns its checkboxes; this mirrors the ticked ids for the
  // bulk remove, and bumping selectionEpoch clears the table's copy.
  const [selectedAssets, setSelectedAssets] = useState<string[]>([])
  const [selectedAssetNames, setSelectedAssetNames] = useState<string[]>([])
  const [selectionEpoch, setSelectionEpoch] = useState(0)

  // Dialog State
  const [editDialogOpen, setEditDialogOpen] = useState(false)
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false)
  const [removeAssetsDialogOpen, setRemoveAssetsDialogOpen] = useState(false)
  const [addAssetsDialogOpen, setAddAssetsDialogOpen] = useState(false)

  // Derived data from hooks - wrapped in useMemo to prevent unnecessary re-renders
  const safeAssets = useMemo(() => assets || [], [assets])
  // The group's finding count and its findings tab cover the same set: open
  // findings on the group's members.
  const safeFindings = useMemo(() => (findings || []).filter((f) => f.open), [findings])
  const { registry } = useAssetTypeRegistry()
  // The registry's label of a stored asset type (never a fixed list).
  const typeLabel = useCallback(
    (type: string) => {
      const def = registry?.types?.find((d) => d.type === type && !d.alias_of)
      return def?.label ?? type.replace(/_/g, ' ')
    },
    [registry]
  )
  // Only the first page of members and findings is loaded. Every figure
  // computed from the loaded rows (the Assets tab, the exports and the
  // breakdowns) says so instead of presenting a partial set as the whole.
  const assetsPartial = !!group && group.assetCount > safeAssets.length
  const findingsPartial = findingsTotal > (findings?.length ?? 0)
  const partialNote = (loaded: number, total: number) =>
    t('assetGroups.detail.partial', 'Based on the first {loaded} of {total}', { loaded, total })
  const findingsHref = (severity?: string) =>
    `/findings?asset_group_id=${encodeURIComponent(id)}${severity ? `&severity=${severity}` : ''}`

  const exportFields = useMemo(() => groupAssetExportFields(t), [t])
  // CSV export of the group's assets. Declared before any early return so the
  // hook order stays stable (rules-of-hooks).
  const { handleExport: exportAssetsCsv } = useCsvExport(
    safeAssets,
    exportFields,
    group ? `asset-group-${group.name}` : 'asset-group'
  )

  // The two breakdowns are counted by the server over all members, not over
  // the loaded page.
  const assetsByType = useMemo(() => breakdown?.assets_by_type ?? {}, [breakdown])
  const findingsBySeverity = useMemo(() => {
    const counts = Object.fromEntries(SEVERITY_LEVELS.map((s) => [s, 0])) as Record<
      SeverityLevel,
      number
    >
    Object.entries(breakdown?.findings_by_severity ?? {}).forEach(([severity, n]) => {
      const s = normalizeSeverity(severity)
      if (s) counts[s] += n
    })
    return counts
  }, [breakdown])

  // Table columns - defined before the early returns (rules-of-hooks).
  const assetColumns = useMemo<ColumnDef<GroupAsset>[]>(
    () => [
      {
        id: 'select',
        enableSorting: false,
        enableHiding: false,
        header: ({ table }) => (
          <Checkbox
            checked={
              table.getIsAllPageRowsSelected() ||
              (table.getIsSomePageRowsSelected() && 'indeterminate')
            }
            onCheckedChange={(value) => table.toggleAllPageRowsSelected(!!value)}
            aria-label={t('assetGroups.detail.selectAll', 'Select all')}
          />
        ),
        cell: ({ row }) => (
          <Checkbox
            checked={row.getIsSelected()}
            onCheckedChange={(value) => row.toggleSelected(!!value)}
            aria-label={t('assetGroups.detail.selectRow', 'Select {name}', {
              name: row.original.name,
            })}
          />
        ),
      },
      {
        accessorKey: 'name',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.asset', 'Asset')}
          />
        ),
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
              {assetTypeIcons[row.original.type] ?? <Server className="h-4 w-4" />}
            </span>
            <span className="font-medium">{row.original.name}</span>
          </div>
        ),
      },
      {
        accessorKey: 'type',
        header: ({ column }) => (
          <DataTableColumnHeader column={column} title={t('assetGroups.detail.col.type', 'Type')} />
        ),
        cell: ({ row }) => <Badge variant="outline">{typeLabel(row.original.type)}</Badge>,
      },
      {
        accessorKey: 'source',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.source', 'Added by')}
          />
        ),
        cell: ({ row }) =>
          row.original.source ? (
            <Badge variant="outline" data-testid="member-source">
              {t(`assetGroups.members.source.${row.original.source}`, row.original.source)}
            </Badge>
          ) : null,
      },
      {
        accessorKey: 'status',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.status', 'Status')}
          />
        ),
        cell: ({ row }) => <AssetStatusBadge status={row.original.status} />,
      },
      {
        accessorKey: 'riskScore',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.riskScore', 'Risk score')}
          />
        ),
        cell: ({ row }) => (
          <RiskScoreBadge
            score={row.original.riskScore}
            scan={assetRiskScan(row.original)}
            size="sm"
          />
        ),
      },
      {
        accessorKey: 'findingCount',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assets.col.openFindings', 'Open findings')}
          />
        ),
        cell: ({ row }) => (
          <OpenFindingsCell assetId={row.original.id} count={row.original.findingCount} />
        ),
      },
      {
        accessorKey: 'lastSeen',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.lastSeen', 'Last seen')}
          />
        ),
        cell: ({ row }) => (
          <span className="text-muted-foreground">
            {formatDate(new Date(row.original.lastSeen))}
          </span>
        ),
      },
      {
        id: 'actions',
        enableHiding: false,
        cell: ({ row }) => (
          <Button
            variant="ghost"
            size="icon"

            onClick={() => router.push(groupMemberHref(row.original.id))}
            aria-label={t('assetGroups.detail.openAsset', 'Open {name}', {
              name: row.original.name,
            })}
            title={t('assetGroups.detail.viewAsset', 'View asset details')}
          >
            <ExternalLink className="h-4 w-4" />
          </Button>
        ),
      },
    ],
    [router, typeLabel, t]
  )

  const findingColumns = useMemo<ColumnDef<GroupFinding>[]>(
    () => [
      {
        accessorKey: 'title',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.finding', 'Finding')}
          />
        ),
        cell: ({ row }) => <span className="font-medium">{row.original.title}</span>,
      },
      {
        accessorKey: 'severity',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.severity', 'Severity')}
          />
        ),
        sortingFn: (a, b) =>
          (SEVERITY_RANK[a.original.severity] ?? 0) - (SEVERITY_RANK[b.original.severity] ?? 0),
        cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
      },
      {
        accessorKey: 'status',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.status', 'Status')}
          />
        ),
        cell: ({ row }) => <FindingStatusBadge status={row.original.status as FindingStatus} />,
      },
      {
        accessorKey: 'assetName',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.asset', 'Asset')}
          />
        ),
        cell: ({ row }) => <span className="text-muted-foreground">{row.original.assetName}</span>,
      },
      {
        accessorKey: 'discoveredAt',
        header: ({ column }) => (
          <DataTableColumnHeader
            column={column}
            title={t('assetGroups.detail.col.discovered', 'Discovered')}
          />
        ),
        cell: ({ row }) => (
          <span className="text-muted-foreground">
            {formatDate(new Date(row.original.discoveredAt))}
          </span>
        ),
      },
      {
        id: 'actions',
        enableHiding: false,
        cell: ({ row }) => (
          <Button
            variant="ghost"
            size="icon"

            onClick={() => router.push(`/findings/${row.original.id}`)}
            aria-label={t('assetGroups.detail.openAsset', 'Open {name}', {
              name: row.original.title,
            })}
            title={t('assetGroups.detail.viewFinding', 'View finding details')}
          >
            <Eye className="h-4 w-4" />
          </Button>
        ),
      },
    ],
    [router, t]
  )

  // Loading state with skeleton UI
  if (groupLoading) {
    return (
      <>
        <Main>
          {/* Header skeleton */}
          <div className="flex items-center gap-4">
            <IconButton variant="ghost" label={t('common.goBack', 'Go back')} disabled>
              <ArrowLeft className="h-5 w-5" />
            </IconButton>
            <div className="flex-1">
              <div className="flex items-center gap-3">
                <Skeleton className="h-12 w-12 rounded-xl" />
                <div>
                  <Skeleton className="h-7 w-48 mb-2" />
                  <Skeleton className="h-4 w-64" />
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Skeleton className="h-6 w-20 rounded-full" />
              <Skeleton className="h-6 w-16 rounded-full" />
            </div>
          </div>

          {/* Stats cards skeleton */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[...Array(4)].map((_, i) => (
              <Card key={i}>
                <CardHeader className="pb-2">
                  <Skeleton className="h-4 w-24 mb-2" />
                  <Skeleton className="h-9 w-16" />
                </CardHeader>
              </Card>
            ))}
          </div>

          {/* Tabs skeleton */}
          <Skeleton className="h-10 w-80 rounded-md" />

          {/* Content skeleton */}
          <div className="grid md:grid-cols-2 gap-6">
            {[...Array(4)].map((_, i) => (
              <Card key={i}>
                <CardHeader>
                  <Skeleton className="h-5 w-40 mb-2" />
                  <Skeleton className="h-4 w-56" />
                </CardHeader>
                <CardContent>
                  <div className="space-y-3">
                    {[...Array(3)].map((_, j) => (
                      <div key={j} className="flex items-center gap-3">
                        <Skeleton className="h-8 w-8 rounded-lg" />
                        <div className="flex-1">
                          <Skeleton className="h-4 w-full max-w-[200px] mb-1" />
                          <Skeleton className="h-2 w-full" />
                        </div>
                      </div>
                    ))}
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        </Main>
      </>
    )
  }

  // A failed request is not "not found": only a 404 says the group is gone.
  const groupNotFound = (groupError as { statusCode?: number } | null)?.statusCode === 404
  if (groupError && !groupNotFound) {
    return (
      <Main>
        <Button
          variant="ghost"
          size="sm"
          className="-ms-2 self-start"
          onClick={() => router.push('/assets/groups')}
        >
          <ArrowLeft className="h-4 w-4" />
          {t('assetGroups.detail.back', 'Back to asset groups')}
        </Button>
        <ErrorState
          title={t('assetGroups.detail.errorTitle', 'this asset group')}
          error={groupError}
          onRetry={() => refreshGroup()}
        />
      </Main>
    )
  }

  // Not found - early return after all hooks
  if (!group) {
    return (
      <>
        <Main>
          <div className="flex flex-col items-center justify-center py-20">
            <FolderKanban className="h-16 w-16 text-muted-foreground/50 mb-4" />
            <h2 className="mb-2 text-section">
              {t('assetGroups.detail.notFound', 'Group not found')}
            </h2>
            <p className="text-muted-foreground mb-4">
              {t(
                'assetGroups.detail.notFoundHint',
                'The asset group does not exist or was deleted.'
              )}
            </p>
            <Button onClick={() => router.push('/assets/groups')}>
              <ArrowLeft className="h-4 w-4" />
              {t('assetGroups.detail.backToGroups', 'Back to groups')}
            </Button>
          </div>
        </Main>
      </>
    )
  }

  const envLabel = (env: string) => t(`assetGroups.environment.${env}`, env)

  // Handlers
  const handleCopyLink = () => {
    copyToClipboard(shareableLink(`/assets/groups/${group.id}`))
    toast.success(t('assetGroups.linkCopied', 'Link copied'))
  }

  const handleEdit = () => {
    setEditDialogOpen(true)
  }

  const handleSaveEdit = async (formData: EditGroupFormData) => {
    try {
      // The asset-groups PUT is a partial update: an omitted key keeps the old
      // value. Send explicit empty string / empty array (not undefined) so
      // clearing a field actually persists instead of silently reverting.
      // owner_email is the exception — the backend 422s on an empty email, so
      // it can't be cleared from here (send undefined to leave it unchanged;
      // clearing it needs a backend change to accept "").
      await updateGroup({
        name: formData.name,
        description: formData.description,
        environment: formData.environment,
        criticality: formData.criticality,
        businessUnit: formData.businessUnit,
        owner: formData.owner,
        ownerEmail: formData.ownerEmail || undefined,
        tags: formData.tags,
      })
      refreshGroup()
      setEditDialogOpen(false)
    } catch {
      // Error already handled by hook with toast
    }
  }

  const handleDelete = async () => {
    try {
      await deleteGroup()
      setDeleteDialogOpen(false)
      router.push('/assets/groups')
    } catch {
      // Error already handled by hook with toast
    }
  }

  const handleRemoveAssets = async () => {
    try {
      await removeAssets(selectedAssets)
      setSelectionEpoch((n) => n + 1)
      setRemoveAssetsDialogOpen(false)
      // Refresh data to get updated counts
      refreshGroup()
    } catch {
      // Error already handled by hook
    }
  }

  const handleAddAssets = async (data: AddAssetsSubmitData) => {
    try {
      // Add existing assets
      if (data.existingAssetIds.length > 0) {
        await addAssets(data.existingAssetIds)
      }
      // Only supports adding existing assets. New asset creation from this view planned for Phase 2.

      setAddAssetsDialogOpen(false)
      // Refresh data to get updated counts
      refreshGroup()
    } catch {
      // Error already handled by hook
    }
  }

  const handleExport = (format: 'CSV' | 'JSON') => {
    if (format === 'CSV') {
      exportAssetsCsv()
      return
    }
    // JSON: export the group plus its assets.
    const payload = {
      group,
      assets: safeAssets,
      ...(assetsPartial ? { partial: { loaded: safeAssets.length, total: group.assetCount } } : {}),
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `asset-group-${group?.name ?? id}-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const moreItems: ActionMenuEntry[] = [
    {
      id: 'copy-link',
      label: t('assetGroups.detail.copyLink', 'Copy link'),
      icon: Link,
      onSelect: handleCopyLink,
    },
    {
      id: 'export-json',
      section: 'export',
      label: t('assetGroups.detail.exportJson', 'Export as JSON'),
      icon: Download,
      onSelect: () => handleExport('JSON'),
    },
    {
      id: 'export-csv',
      section: 'export',
      label: t('assetGroups.detail.exportCsv', 'Export as CSV'),
      icon: Download,
      onSelect: () => handleExport('CSV'),
    },
    ...(can(Permission.AssetGroupsDelete)
      ? [
          {
            id: 'delete',
            label: t('assetGroups.detail.deleteGroup', 'Delete group'),
            icon: Trash2,
            destructive: true,
            onSelect: () => setDeleteDialogOpen(true),
          },
        ]
      : []),
  ]

  return (
    <>
      <Main>
        <PageStack>
          {/* Header with Back Button */}
          <Button
            variant="ghost"
            size="sm"
            className="-ms-2 self-start"
            onClick={() => router.push('/assets/groups')}
          >
            <ArrowLeft className="h-4 w-4" />
            {t('assetGroups.detail.back', 'Back to asset groups')}
          </Button>
          <PageHeader
            title={group.name}
            description={
              <div className="flex flex-wrap items-center gap-2">
                {group.description && (
                  <ClampedText lines={DESCRIPTION_LINES} className="basis-full">
                    {group.description}
                  </ClampedText>
                )}
                <Badge variant="outline">{envLabel(group.environment)}</Badge>
                <CriticalityBadge
                  criticality={group.criticality as Criticality}
                  showTooltip={false}
                />
              </div>
            }
          >
            {/* New scan filled with this group; the API checks the group and scope on create. */}
            <Can permission={Permission.ScansWrite}>
              <Button variant="outline" size="sm" asChild>
                <NextLink
                  href={newScanHref({
                    groupId: group.id,
                    from: { kind: 'asset_group', id: group.id },
                  })}
                >
                  <Radar className="h-4 w-4" aria-hidden />
                  {t('assetGroups.detail.scan')}
                </NextLink>
              </Button>
            </Can>
            <Can permission={Permission.AssetGroupsWrite}>
              <Button variant="outline" size="sm" onClick={handleEdit}>
                <Pencil className="h-4 w-4" />
                {t('assetGroups.detail.edit', 'Edit')}
              </Button>
            </Can>
            <ActionMenu
              title={group.name}
              label={t('common.actionMenu.more', 'More actions')}
              items={moreItems}
              trigger={
                <Button
                  variant="outline"
                  size="icon"
                  aria-label={t('common.actionMenu.more', 'More actions')}
                >
                  <MoreHorizontal className="h-4 w-4" aria-hidden />
                </Button>
              }
            />
          </PageHeader>

          {/* metric-error-ok: both numbers are the loaded group's own counts (a failed load shows the error state instead) */}
          <MetricStrip
            items={[
              {
                key: 'assets',
                label: t('assetGroups.detail.stat.assets', 'Total assets'),
                value: group.assetCount,
                onClick: () => handleTabChange('assets'),
              },
              {
                key: 'findings',
                label: t('assetGroups.detail.stat.findings', 'Findings'),
                value: group.findingCount,
                onClick: () => handleTabChange('findings'),
              },
            ]}
          />

          <MetaLine
            items={[
              <MetaItem key="risk" label={t('assetGroups.detail.stat.riskScore', 'Risk score')}>
                <RiskScoreBadge score={group.riskScore} scan={groupRiskScan(group)} />
              </MetaItem>,
              <MetaItem
                key="updated"
                label={t('assetGroups.detail.stat.lastUpdated', 'Last updated')}
              >
                {formatDate(new Date(group.updatedAt))}
              </MetaItem>,
            ]}
          />

          {group.rule && <RuleStatusNote rule={group.rule} />}

          {/* Tabs */}
          <Tabs value={activeTab} onValueChange={handleTabChange}>
            <TabsList>
              <TabsTrigger value="overview">
                {t('assetGroups.detail.tab.overview', 'Overview')}
              </TabsTrigger>
              <TabsTrigger value="assets">
                {t('assetGroups.detail.tab.assets', 'Assets')}{' '}
                <TabsCount value={group.assetCount} />
              </TabsTrigger>
              <TabsTrigger value="findings">
                {t('assetGroups.detail.tab.findings', 'Findings')}{' '}
                <TabsCount value={group.findingCount} />
              </TabsTrigger>
              <TabsTrigger value="history">
                {t('assetGroups.detail.tab.history', 'History')}
              </TabsTrigger>
            </TabsList>

            {/* Overview Tab */}
            <TabsContent value="overview">
              <div className="grid md:grid-cols-2 gap-6">
                {/* Asset Distribution */}
                <Card>
                  <CardHeader>
                    <CardTitle>{t('assets.groups.detail.typesTitle', 'Assets by type')}</CardTitle>
                    <CardDescription>
                      {t('assets.groups.detail.typesDesc', 'The group’s members by asset type')}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    {!breakdown ? (
                      <BreakdownUnknown error={breakdownError} onRetry={() => refreshBreakdown()} />
                    ) : Object.keys(assetsByType).length === 0 ? (
                      <EmptyState
                        icon={Package}
                        title={t('assetGroups.detail.noAssetsYet', 'No assets in this group yet')}
                        card={false}
                      />
                    ) : (
                      <div className="space-y-4">
                        {Object.entries(assetsByType).map(([type, count]) => (
                          <div key={type} className="flex items-center gap-3">
                            <div className="h-8 w-8 rounded-lg bg-muted flex items-center justify-center">
                              {assetTypeIcons[type] || <Server className="h-4 w-4" />}
                            </div>
                            <div className="flex-1">
                              <div className="flex items-center justify-between mb-1">
                                <span className="text-sm font-medium">{typeLabel(type)}</span>
                                <span className="text-sm text-muted-foreground">
                                  {formatNumber(count)}
                                </span>
                              </div>
                              <Progress
                                value={(count / Math.max(group.assetCount, 1)) * 100}
                                className="h-2"
                              />
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </CardContent>
                </Card>

                {/* Finding Severity */}
                <Card>
                  <CardHeader>
                    <CardTitle>
                      {t('assets.groups.detail.severityTitle', 'Open findings by severity')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'assets.groups.detail.severityDesc',
                        'The same findings as the group’s count; each row opens them'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    {!breakdown && (
                      <BreakdownUnknown error={breakdownError} onRetry={() => refreshBreakdown()} />
                    )}
                    <div className="space-y-3">
                      {(breakdown ? Object.entries(findingsBySeverity) : []).map(
                        ([severity, count]) => (
                          <NextLink
                            key={severity}
                            href={findingsHref(severity)}
                            className="flex items-center justify-between rounded-md px-1 py-0.5 hover:bg-muted"
                            aria-label={t(
                              'assets.groups.detail.severityLink',
                              'Open {count} {severity} findings of this group',
                              { count, severity }
                            )}
                          >
                            <div className="flex items-center gap-2">
                              <SeverityBadge severity={severity as GroupFinding['severity']} />
                            </div>
                            <span className="font-medium tabular-nums">{formatNumber(count)}</span>
                          </NextLink>
                        )
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Risk Score */}
                <Card>
                  <CardHeader>
                    <CardTitle>
                      {t('assetGroups.detail.riskAssessment', 'Risk assessment')}
                    </CardTitle>
                    <CardDescription>
                      {t(
                        'assetGroups.detail.riskAssessmentDesc',
                        'Highest asset risk score in the group'
                      )}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="flex items-center gap-4">
                      <RiskScoreBadge
                        score={group.riskScore}
                        scan={groupRiskScan(group)}
                        size="lg"
                      />
                      <div className="flex-1">
                        <Progress
                          value={group.riskScore}
                          className={cn(
                            'h-3',
                            group.riskScore >= 80
                              ? SEVERITY_PROGRESS_COLORS.critical
                              : group.riskScore >= 60
                                ? SEVERITY_PROGRESS_COLORS.high
                                : group.riskScore >= 40
                                  ? SEVERITY_PROGRESS_COLORS.medium
                                  : '[&>div]:bg-success'
                          )}
                        />
                        <div className="flex justify-between mt-1 text-xs text-muted-foreground">
                          <span>{t('severity.low', 'Low')}</span>
                          <span>{t('severity.medium', 'Medium')}</span>
                          <span>{t('severity.high', 'High')}</span>
                          <span>{t('severity.critical', 'Critical')}</span>
                        </div>
                      </div>
                    </div>
                  </CardContent>
                </Card>

                {/* Group Info */}
                <Card>
                  <CardHeader>
                    <CardTitle>{t('assetGroups.detail.info.title', 'Group information')}</CardTitle>
                    <CardDescription>
                      {t('assetGroups.detail.info.desc', 'Metadata and details')}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-3 text-sm">
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">
                          {t('assetGroups.detail.info.created', 'Created')}
                        </span>
                        <span>{formatDate(new Date(group.createdAt))}</span>
                      </div>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">
                          {t('assetGroups.detail.info.updated', 'Updated')}
                        </span>
                        <span>{formatDate(new Date(group.updatedAt))}</span>
                      </div>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">
                          {t('assetGroups.detail.info.environment', 'Environment')}
                        </span>
                        <Badge variant="outline">{envLabel(group.environment)}</Badge>
                      </div>
                      <Separator />
                      <div className="flex justify-between">
                        <span className="text-muted-foreground">
                          {t('assetGroups.detail.info.criticality', 'Criticality')}
                        </span>
                        <CriticalityBadge
                          criticality={group.criticality as Criticality}
                          showTooltip={false}
                        />
                      </div>
                      {group.businessUnit && (
                        <>
                          <Separator />
                          <div className="flex justify-between items-center">
                            <span className="text-muted-foreground flex items-center gap-1">
                              <Building2 className="h-3 w-3" />
                              {t('assetGroups.detail.info.businessUnit', 'Business unit')}
                            </span>
                            <span>{group.businessUnit}</span>
                          </div>
                        </>
                      )}
                    </div>
                  </CardContent>
                </Card>

                {/* Owner Info */}
                {(group.owner || group.ownerEmail) && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <User className="h-4 w-4" />
                        {t('assetGroups.detail.owner', 'Owner')}
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <div className="flex items-center gap-3">
                        <div className="flex h-10 w-10 items-center justify-center rounded-full bg-muted">
                          <User className="h-5 w-5" />
                        </div>
                        <div>
                          <p className="font-medium">
                            {group.owner || t('assetGroups.detail.unassigned', 'Unassigned')}
                          </p>
                          {group.ownerEmail && (
                            <p className="text-sm text-muted-foreground flex items-center gap-1">
                              <Mail className="h-3 w-3" />
                              {group.ownerEmail}
                            </p>
                          )}
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                )}

                {/* Tags */}
                {group.tags && group.tags.length > 0 && (
                  <Card>
                    <CardHeader>
                      <CardTitle className="flex items-center gap-2">
                        <Tags className="h-4 w-4" />
                        {t('assetGroups.detail.tags', 'Tags')}
                      </CardTitle>
                    </CardHeader>
                    <CardContent>
                      <div className="flex flex-wrap gap-2">
                        {group.tags.map((tag) => (
                          <Badge key={tag} variant="secondary">
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    </CardContent>
                  </Card>
                )}
              </div>
            </TabsContent>

            {/* Assets Tab */}
            <TabsContent value="assets">
              {assetsPartial && (
                <p className="mb-2 text-xs text-muted-foreground">
                  {partialNote(safeAssets.length, group.assetCount)}
                </p>
              )}
              <DataTable
                columns={assetColumns}
                data={safeAssets}
                getRowId={(a) => a.id}
                isLoading={assetsLoading}
                searchKey="name"
                searchPlaceholder={t('assetGroups.detail.searchAssets', 'Search assets…')}
                onSelectionChange={(rows) => {
                  setSelectedAssets(rows.map((a) => a.id))
                  setSelectedAssetNames(rows.map((a) => a.name))
                }}
                resetSelectionKey={selectionEpoch}
                showSelectionCount={false}
                onRowClick={(a) => router.push(groupMemberHref(a.id))}
                toolbarEnd={
                  <>
                    {selectedAssets.length > 0 && (
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setRemoveAssetsDialogOpen(true)}
                      >
                        <X className="h-4 w-4" />
                        {t('assetGroups.detail.removeSelected', 'Remove {count} from group', {
                          count: selectedAssets.length,
                        })}
                      </Button>
                    )}
                    <Button size="sm" onClick={() => setAddAssetsDialogOpen(true)}>
                      <Plus className="h-4 w-4" />
                      {t('assetGroups.detail.addAssets', 'Add assets')}
                    </Button>
                  </>
                }
                emptyMessage={t('assetGroups.detail.emptyAssets', 'No assets in this group')}
                emptyDescription={t(
                  'assetGroups.detail.emptyAssetsHint',
                  'Add assets to this group to track and manage them together'
                )}
              />
            </TabsContent>

            {/* Findings Tab */}
            <TabsContent value="findings">
              {findingsPartial && (
                <p className="mb-2 text-xs text-muted-foreground">
                  {partialNote(findings?.length ?? 0, findingsTotal)}
                </p>
              )}
              <DataTable
                columns={findingColumns}
                data={safeFindings}
                getRowId={(f) => f.id}
                isLoading={findingsLoading}
                searchPlaceholder={t('assetGroups.detail.searchFindings', 'Search findings…')}
                onRowClick={(f) => router.push(`/findings/${f.id}`)}
                emptyMessage={
                  group.findingCount > 0
                    ? t('assetGroups.detail.noOpenLoaded', 'No open findings in the loaded rows')
                    : t('assetGroups.detail.emptyFindings', 'No findings')
                }
                emptyDescription={
                  group.findingCount > 0
                    ? t(
                        'assetGroups.detail.noOpenLoadedHint',
                        '{count} findings belong to this group; open the findings list to see them all.',
                        { count: group.findingCount }
                      )
                    : t(
                        'assetGroups.detail.emptyFindingsHint',
                        'No security findings have been discovered for assets in this group'
                      )
                }
              />
            </TabsContent>

            {/* History Tab: who joined and left, and why */}
            <TabsContent value="history">
              <GroupHistoryPanel groupId={group.id} />
            </TabsContent>
          </Tabs>
        </PageStack>
      </Main>

      {/* Edit Dialog */}
      <EditGroupDialog
        open={editDialogOpen}
        onOpenChange={setEditDialogOpen}
        group={group}
        onSubmit={handleSaveEdit}
        isSubmitting={isUpdating}
      />

      {/* Delete Dialog */}
      <ConfirmDialog
        open={deleteDialogOpen}
        onOpenChange={setDeleteDialogOpen}
        title={t('confirm.assetGroup.deleteTitle', 'Delete the asset group "{name}"?', {
          name: group.name,
        })}
        desc={t(
          'confirm.assetGroup.deleteDesc',
          'The group is deleted for good and its assets leave it; scans and rules that target the group no longer cover them. The assets themselves are kept.'
        )}
        confirmText={
          isDeleting
            ? t('confirm.deleting', 'Deleting…')
            : t('confirm.assetGroup.deleteButton', 'Delete group')
        }
        destructive
        typeToConfirm={confirmName(group.name, group.id)}
        isLoading={isDeleting}
        handleConfirm={handleDelete}
      />

      {/* Remove Assets Dialog */}
      <ConfirmDialog
        open={removeAssetsDialogOpen}
        onOpenChange={setRemoveAssetsDialogOpen}
        title={
          selectedAssets.length === 1
            ? t('confirm.assetGroup.removeAssetsTitleOne', 'Remove 1 asset from {group}?', {
                group: group.name,
              })
            : t('confirm.assetGroup.removeAssetsTitle', 'Remove {count} assets from {group}?', {
                count: selectedAssets.length,
                group: group.name,
              })
        }
        desc={t(
          'confirm.assetGroup.removeAssetsDesc',
          'The selected assets leave the group, so scans and rules that target the group no longer cover them. The assets themselves are not deleted.'
        )}
        confirmText={
          isRemovingAssets
            ? t('confirm.removing', 'Removing…')
            : t('confirm.assetGroup.removeAssetsButton', 'Remove {count} from group', {
                count: selectedAssets.length,
              })
        }
        destructive
        isLoading={isRemovingAssets}
        handleConfirm={handleRemoveAssets}
      >
        <ConfirmSample names={selectedAssetNames} total={selectedAssets.length} />
      </ConfirmDialog>

      {/* Add Assets Dialog */}
      <AddAssetsDialog
        open={addAssetsDialogOpen}
        onOpenChange={setAddAssetsDialogOpen}
        groupName={group.name}
        groupAssets={safeAssets}
        onSubmit={handleAddAssets}
        onRemove={async (assetId) => {
          await removeAssets([assetId])
          mutateAssets()
          refreshGroup()
        }}
        isSubmitting={isAddingAssets}
        isRemoving={isRemovingAssets}
      />
    </>
  )
}
