'use client'

/**
 * External attack surface: every internet-facing (exposure = public) asset,
 * served page by page by the assets API.
 *
 * Every number on this page comes from the server (RFC-036 E8). Before, the
 * page loaded the first 100 assets of scope "external" (a scope nothing sets
 * automatically), computed its cards from that page, showed "Expiring certs"
 * from a field the API never returns (always 0) and a hard-coded "94%"
 * coverage card.
 */

import { assetRiskScan } from '@/features/shared/lib/risk-scan'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useRouter } from 'next/navigation'
import type { ColumnDef } from '@tanstack/react-table'
import { Download, Eye, MoreHorizontal, Pencil, Plus, Radar, RefreshCw, Trash2 } from 'lucide-react'
import { ActionMenu } from '@/components/ui/action-menu'
import { useIsMobile } from '@/hooks/use-mobile'
import { toast } from 'sonner'
import { ToolbarAction } from '@/features/shared/components/toolbar-action'

import { Main } from '@/components/layout'
import {
  DataTable,
  DataTableRowActions,
  ErrorState,
  MetricStrip,
  PageHeader,
  PageStack,
  RelativeTime,
  RiskScoreBadge,
  StackedCell,
  type MetricStripItem,
} from '@/features/shared'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { FilterSelect } from '@/features/shared/components/filter-select'
import { useTranslation } from '@/context/i18n-provider'
import { archiveAndReport, deleteAssetSafely } from '@/features/assets/lib/safe-delete'
import { AssetDeleteDialogShared } from '@/features/assets/components/asset-delete-dialog-shared'
import {
  createAsset,
  updateAsset,
  useAssets,
  type Asset,
  type AssetSearchFilters,
  type CreateAssetInput,
} from '@/features/assets'
import { useAssetEdit } from '@/features/assets/hooks/use-asset-edit'
import { fetchAllAssets } from '@/features/assets/hooks/use-assets'
import { sortLikeList } from '@/features/assets/lib/inventory-export'
import {
  exportFailedText,
  exportFileName,
  exportLimitedText,
} from '@/features/shared/lib/export-result'
import { ipAddresses } from '@/features/assets/lib/service-facts'
import {
  IP_ADDRESSES_KEY,
  propertyStrings,
  propertyValue,
} from '@/features/asset-types/lib/property-schema'
import type { AssetMetadata } from '@/features/assets/types'
import { toastIfDuplicateAsset } from '@/features/assets/lib/duplicate-asset'
import {
  nameProblemFromError,
  nameProblemText,
  typedNameProblem,
  type NameProblem,
} from '@/features/assets/lib/typed-name'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import {
  LabelChips,
  OpenFindingsCell,
  SurfaceFactsLine,
  cellsForType,
} from '@/features/assets/components/service-cells'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { useExposures } from '@/features/exposures/hooks'
import type { ScanCandidate } from '@/features/scans/components/scan-assets-dialog'
import { LazyScanAssetsDialog } from '@/features/scans/components/lazy-dialogs'
import { useTenant } from '@/context/tenant-provider'
import { useRiskThresholds } from '@/context/risk-scoring-provider'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useListParams } from '@/hooks/use-list-params'
import { exportToCsv } from '@/hooks/use-csv-export'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Can, Permission, usePermissions } from '@/lib/permissions'
import { ACTIONABLE_SEVERITIES } from '@/lib/severity'
import type { RiskLevelThresholds } from '@/features/shared/types'
import { tagChange } from '@/features/assets/lib/tag-change'
import {
  externalSurfaceFilters,
  riskRange,
  type RiskBand,
} from '@/features/attack-surface/lib/external-filters'

const PAGE_SIZES = [20, 50, 100]
/** The order of the list, and of its CSV. */
const LIST_SORT = '-risk_score'

// The list behind the figure: the certificate category holds exactly the two
// certificate types it counts.
const CERT_EXPOSURES_HREF =
  '/attack-surface/exposures?category=certificates&state=active&monitoring=all'

const TYPE_VALUES = [
  'domain',
  'subdomain',
  'ip_address',
  'service',
  'application',
  'certificate',
  'host',
] as const

const RISK_VALUES: readonly RiskBand[] = ACTIONABLE_SEVERITIES

const CREATE_TYPES = ['domain', 'subdomain', 'ip_address', 'service', 'certificate'] as const

type TFn = ReturnType<typeof useTranslation>['t']

/** An asset type in words; an unlisted type is shown as a sentence. */
function typeLabel(t: TFn, type?: string): string {
  switch (type) {
    case 'domain':
      return t('attackSurface.external.type.domain', 'Domain')
    case 'subdomain':
      return t('attackSurface.external.type.subdomain', 'Subdomain')
    case 'ip_address':
      return t('attackSurface.external.type.ip_address', 'IP address')
    case 'service':
      return t('attackSurface.external.type.service', 'Service')
    case 'application':
      return t('attackSurface.external.type.application', 'Application')
    case 'certificate':
      return t('attackSurface.external.type.certificate', 'Certificate')
    case 'host':
      return t('attackSurface.external.type.host', 'Host')
    case 'network':
      return t('attackSurface.external.type.network', 'Network')
    default:
      return t('attackSurface.external.type.other', 'Other')
  }
}

function riskLabel(t: TFn, band: RiskBand): string {
  switch (band) {
    case 'critical':
      return t('attackSurface.external.risk.critical', 'Critical')
    case 'high':
      return t('attackSurface.external.risk.high', 'High')
    case 'medium':
      return t('attackSurface.external.risk.medium', 'Medium')
    case 'low':
      return t('attackSurface.external.risk.low', 'Low')
  }
}

/**
 * The asset's first known IP, read through service-facts. It used to read
 * `metadata.ip_address` as a string, but ingest stores a map under that key
 * for IP assets, which rendered an object into the table.
 */
function ipOf(a: Asset): string | undefined {
  return ipAddresses(a)[0]
}

interface FormState {
  name: string
  type: (typeof CREATE_TYPES)[number]
  parentDomain: string
  /** Every stored address, comma-separated: a saved list replaces the stored one. */
  ipAddresses: string
  port: string
  notes: string
}

const EMPTY_FORM: FormState = {
  name: '',
  type: 'subdomain',
  parentDomain: '',
  ipAddresses: '',
  port: '',
  notes: '',
}

/** The fields of the form that are properties of the asset. */
const PROPERTY_FIELDS = [
  ['ipAddresses', IP_ADDRESSES_KEY],
  ['port', 'port'],
  ['parentDomain', 'parent_domain'],
] as const

/** What the edit form shows for an asset. */
function formOf(a: Asset): FormState {
  const parentDomain = propertyValue(a.metadata, 'parent_domain')
  const port = propertyValue(a.metadata, 'port')
  return {
    name: a.name,
    type: (CREATE_TYPES as readonly string[]).includes(a.type)
      ? (a.type as FormState['type'])
      : 'subdomain',
    parentDomain: typeof parentDomain === 'string' ? parentDomain : '',
    ipAddresses: propertyStrings(a.metadata, IP_ADDRESSES_KEY).join(', '),
    port: port != null ? String(port) : '',
    notes: a.description || '',
  }
}

/** A count from the assets API: one row is fetched, only the total is used. */
function useAssetCount(filters: AssetSearchFilters) {
  const { total, totalCapped, isLoading, error } = useAssets({ ...filters, page: 1, pageSize: 1 })
  return { total, totalCapped, isLoading, error }
}

export default function ExternalSurfacePage() {
  const { t } = useTranslation()
  const router = useRouter()
  const { currentTenant } = useTenant()
  const { can } = usePermissions()
  const isPhone = useIsMobile()
  const thresholds: RiskLevelThresholds = useRiskThresholds()

  const [qParam, setQParam] = useUrlFilter('q', '')
  const [typeParam, setTypeParam] = useUrlFilter('type', 'all')
  const [riskParam, setRiskParam] = useUrlFilter('risk', 'all')
  const [findingsParam, setFindingsParam] = useUrlFilter('findings', 'all')
  const list = useListParams({ pageSizes: PAGE_SIZES })
  const { pagination, setPagination, setPage } = list

  const [searchInput, setSearchInput] = useState(qParam)
  const search = useSearchQuery(searchInput).term
  // Push the debounced search into the URL and back to page 1. The ref holds
  // the last value written, so the URL echoing it back (or a new setter
  // identity) never re-triggers the reset to page 1.
  const pushedSearch = useRef(qParam)
  useEffect(() => {
    if (search === pushedSearch.current) return
    pushedSearch.current = search
    setQParam(search)
    setPage(1)
  }, [search, setQParam, setPage])

  const listFilters = useMemo(
    () =>
      externalSurfaceFilters(
        {
          search: qParam,
          type: typeParam,
          risk: riskParam as RiskBand | 'all',
          withFindings: findingsParam === 'true',
        },
        thresholds
      ),
    [qParam, typeParam, riskParam, findingsParam, thresholds]
  )

  const {
    assets,
    total,
    totalCapped,
    isLoading,
    error,
    mutate: refetchAssets,
  } = useAssets({
    ...listFilters,
    page: pagination.pageIndex + 1,
    pageSize: pagination.pageSize,
    sort: LIST_SORT,
  })

  // Headline numbers: each one is a server count over ALL internet-facing
  // assets (not the current page, not the current search).
  const base = externalSurfaceFilters({}, thresholds)
  const allCount = useAssetCount(base)
  const criticalCount = useAssetCount({ ...base, ...riskRange('critical', thresholds) })
  const withFindingsCount = useAssetCount({ ...base, hasFindings: true })
  // GET /exposures needs findings:read and exposures:read (the hook gates on both).
  const canReadExposures = can(Permission.FindingsRead) && can(Permission.ExposuresRead)
  const { total: expiringCerts, error: certsError } = useExposures(currentTenant?.id ?? null, {
    event_types: ['certificate_expiring', 'certificate_expired'],
    states: ['active'],
    per_page: 1,
  })

  const metrics: MetricStripItem[] = [
    {
      key: 'all',
      label: t('attackSurface.external.metric.all', 'Internet-facing assets'),
      value: allCount.total,
      capped: allCount.totalCapped,
      onClick: () => {
        setRiskParam('all')
        setFindingsParam('all')
        setPage(1)
      },
      active: riskParam === 'all' && findingsParam === 'all',
      isDefault: true,
    },
    {
      key: 'critical',
      label: t('attackSurface.external.metric.critical', 'Critical risk'),
      value: criticalCount.total,
      capped: criticalCount.totalCapped,
      tone: 'danger',
      hint: t('attackSurface.external.metric.criticalHint', 'Risk score {min} or more', {
        min: thresholds.critical_min,
      }),
      onClick: () => {
        setRiskParam(riskParam === 'critical' ? 'all' : 'critical')
        setPage(1)
      },
      active: riskParam === 'critical',
    },
    {
      key: 'findings',
      label: t('attackSurface.external.metric.findings', 'With open findings'),
      value: withFindingsCount.total,
      capped: withFindingsCount.totalCapped,
      tone: 'warning',
      onClick: () => {
        setFindingsParam(findingsParam === 'true' ? 'all' : 'true')
        setPage(1)
      },
      active: findingsParam === 'true',
    },
    {
      key: 'certs',
      label: t('attackSurface.external.metric.certs', 'Expiring certificates'),
      // "—", never a false 0, when the count cannot be read.
      value: canReadExposures && !certsError ? expiringCerts : '—',
      tone: 'warning',
      hint: !canReadExposures
        ? t('attackSurface.external.metric.certsNoAccess', 'Needs permission to read exposures')
        : certsError
          ? t('attackSurface.external.metric.certsError', 'Could not be loaded')
          : t('attackSurface.external.metric.certsHint', 'Open, expired included'),
      href: canReadExposures ? CERT_EXPOSURES_HREF : undefined,
    },
  ]
  const metricsLoading =
    (allCount.isLoading || criticalCount.isLoading || withFindingsCount.isLoading) &&
    allCount.total === 0

  // ---- create / edit / delete -------------------------------------------
  const [isCreateOpen, setIsCreateOpen] = useState(false)
  const [editAsset, setEditAsset] = useState<Asset | null>(null)
  const [deleteAsset, setDeleteAsset] = useState<Asset | null>(null)
  const [formData, setFormData] = useState<FormState>(EMPTY_FORM)
  const [submitting, setSubmitting] = useState(false)
  // The name as a name of its type (a host name for a domain): said under
  // the field, by the form's own check or from the API's refusal.
  const [nameError, setNameError] = useState<string | null>(null)
  // Said under the notes: someone else changed them while the form was open.
  const [notesError, setNotesError] = useState<string | null>(null)
  const { save, changedMeanwhile } = useAssetEdit(editAsset)
  const refuseName = (problem: NameProblem) => {
    setNameError(nameProblemText(t, problem))
    document.getElementById('ext-name')?.focus()
  }
  const [scanCandidates, setScanCandidates] = useState<ScanCandidate[]>([])
  const [scanDialogOpen, setScanDialogOpen] = useState(false)

  const addresses = formData.ipAddresses
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const metadataFromForm = (): AssetMetadata => ({
    ...(addresses.length > 0 ? { ip_addresses: addresses } : {}),
    ...(formData.port ? { port: Number(formData.port) } : {}),
    ...(formData.parentDomain ? { parent_domain: formData.parentDomain } : {}),
  })

  const handleCreate = async () => {
    if (submitting) return
    if (!formData.name) {
      toast.error(t('attackSurface.external.enterName', 'Enter an asset name'))
      return
    }
    const problem = typedNameProblem(formData.name, formData.type)
    if (problem) {
      refuseName(problem)
      return
    }
    setSubmitting(true)
    try {
      // exposure 'public' is what puts an asset on this page.
      await createAsset({
        name: formData.name,
        type: formData.type as CreateAssetInput['type'],
        scope: 'external',
        exposure: 'public',
        description: formData.notes || undefined,
        metadata: metadataFromForm(),
      })
      toast.success(t('attackSurface.external.added', 'External asset added.'))
      setIsCreateOpen(false)
      setFormData(EMPTY_FORM)
      await refetchAssets()
    } catch (e) {
      const refused = nameProblemFromError(e)
      if (refused) {
        refuseName(refused)
        return
      }
      // A name that already exists is a 409 that may link to the asset.
      if (!toastIfDuplicateAsset(e, router.push)) {
        toast.error(
          getErrorMessage(e, t('attackSurface.external.addFailed', 'Could not add external asset'))
        )
      }
    } finally {
      setSubmitting(false)
    }
  }

  const handleEdit = async () => {
    if (submitting) return
    if (!editAsset || !formData.name) {
      toast.error(t('attackSurface.external.enterName', 'Enter an asset name'))
      return
    }
    // A rename is checked; a name left as a scanner reported it is not.
    const problem =
      formData.name.trim() === editAsset.name
        ? null
        : typedNameProblem(formData.name, editAsset.type, editAsset.subType)
    if (problem) {
      refuseName(problem)
      return
    }
    setSubmitting(true)
    try {
      // Only a field the person changed is sent; one they cleared as an
      // explicit null (and the notes as an empty string), since the server
      // merges properties and would keep the old value.
      const shown = formOf(editAsset)
      const typed: Record<string, unknown> = { ...metadataFromForm() }
      const metadata: Record<string, unknown> = {}
      for (const [field, key] of PROPERTY_FIELDS) {
        if (formData[field] !== shown[field]) metadata[key] = typed[key] ?? null
      }
      await save(editAsset, {
        name: formData.name.trim(),
        description: formData.notes,
        ...(Object.keys(metadata).length > 0 ? { metadata: metadata as AssetMetadata } : {}),
      })
      toast.success(t('attackSurface.external.updated', 'External asset updated.'))
      setEditAsset(null)
      setFormData(EMPTY_FORM)
      await refetchAssets()
    } catch (e) {
      const refused = nameProblemFromError(e)
      if (refused) {
        refuseName(refused)
        return
      }
      const changed = changedMeanwhile(e)
      if (changed) {
        setNameError(changed.name ?? null)
        setNotesError(changed.description ?? null)
        document.getElementById(changed.name ? 'ext-name' : 'ext-notes')?.focus()
        return
      }
      toast.error(
        getErrorMessage(
          e,
          t('attackSurface.external.updateFailed', 'Could not update external asset')
        )
      )
    } finally {
      setSubmitting(false)
    }
  }

  const handleDelete = async () => {
    if (!deleteAsset) return
    // Refused when the asset has findings: the toast offers Archive.
    const result = await deleteAssetSafely(deleteAsset.id, deleteAsset.name, refetchAssets, t)
    if (result !== 'failed') setDeleteAsset(null)
  }

  const handleArchive = async () => {
    if (!deleteAsset) return
    const res = await archiveAndReport([deleteAsset.id], refetchAssets, t)
    if (res.failed.length === 0) setDeleteAsset(null)
  }

  const openEdit = useCallback((a: Asset) => {
    setFormData(formOf(a))
    setNameError(null)
    setNotesError(null)
    setEditAsset(a)
  }, [])

  const openScanDialog = (items: Asset[]) => {
    setScanCandidates(
      items.map((a) => ({
        id: a.id,
        label: a.name || ipOf(a) || a.id,
        target: (ipOf(a) || a.name || '').trim(),
      }))
    )
    setScanDialogOpen(true)
  }

  // "+ Add label" on a row: the added label only (a tag stored since the list
  // loaded stays), then refetch.
  const saveRowLabels = useCallback(
    async (id: string, shown: string[], tags: string[]) => {
      try {
        await updateAsset(id, tagChange(shown, tags))
        toast.success(t('attackSurface.external.labelAdded', 'Label added.'))
        await refetchAssets()
      } catch (e) {
        toast.error(
          getErrorMessage(e, t('attackSurface.external.labelFailed', 'Could not add the label'))
        )
        throw e
      }
    },
    [refetchAssets, t]
  )
  const canWriteAssets = can(Permission.AssetsWrite)

  const handleExport = async () => {
    try {
      const { assets: all, limited, textOrder } = await fetchAllAssets(listFilters)
      if (limited) toast.warning(exportLimitedText(t, all.length))
      exportToCsv(
        sortLikeList(all, LIST_SORT, textOrder),
        [
          { header: t('attackSurface.external.csv.name', 'Name'), accessor: (a) => a.name },
          { header: t('attackSurface.external.csv.type', 'Type'), accessor: (a) => a.type },
          {
            header: t('attackSurface.external.csv.ip', 'IP addresses'),
            accessor: (a) => ipAddresses(a).join(';'),
          },
          {
            header: t('attackSurface.external.csv.risk', 'Risk score'),
            accessor: (a) => a.riskScore,
          },
          {
            header: t('attackSurface.external.csv.findings', 'Findings'),
            accessor: (a) => a.findingCount,
          },
          {
            header: t('attackSurface.external.csv.lastSeen', 'Last seen'),
            accessor: (a) => a.lastSeen ?? '',
          },
        ],
        exportFileName('external-assets', all.length, limited),
        t
      )
    } catch (e) {
      toast.error(
        exportFailedText(
          t,
          e,
          getErrorMessage(e, t('attackSurface.external.exportFailed', 'Export failed'))
        )
      )
    }
  }

  const columns = useMemo<ColumnDef<Asset>[]>(
    () => [
      {
        id: 'name',
        // The row's name: a long one ends in an ellipsis, its full text the
        // cell's title.
        meta: { kind: 'name', label: t('attackSurface.external.col.asset', 'Asset') },
        header: t('attackSurface.external.col.asset', 'Asset'),
        enableSorting: false,
        cell: ({ row }) => (
          <StackedCell
            truncate
            primary={<span className="font-medium">{row.original.name}</span>}
            secondary={typeLabel(t, row.original.type)}
          />
        ),
      },
      {
        // Status, IP / CNAME, technologies, TLS …: the shared service cells,
        // chosen per type by cellsForType. IPs are among them, so there is
        // no separate IP column.
        id: 'service',
        meta: {
          // Chips that fold into "+N", as on the inventory.
          kind: 'tags',
          minWidth: 268,
          maxWidth: 440,
          sizeReason:
            'service facts fold into "+N": a floor for the status, the port and "+N", a cap so the facts line does not take the row',
          label: t('attackSurface.external.col.service', 'Service facts'),
        },
        header: t('attackSurface.external.col.service', 'Service facts'),
        enableSorting: false,
        cell: ({ row }) =>
          cellsForType(row.original.type, row.original.subType) ? (
            <SurfaceFactsLine asset={row.original} />
          ) : (
            <EmptyCell />
          ),
      },
      {
        id: 'risk',
        meta: { kind: 'risk' },
        header: t('attackSurface.external.col.risk', 'Risk'),
        enableSorting: false,
        cell: ({ row }) => (
          <RiskScoreBadge
            score={row.original.riskScore}
            scan={assetRiskScan(row.original)}
            size="sm"
          />
        ),
      },
      {
        id: 'findings',
        meta: { kind: 'number' },
        header: t('assets.col.openFindings', 'Open findings'),
        enableSorting: false,
        cell: ({ row }) => (
          <OpenFindingsCell assetId={row.original.id} count={row.original.findingCount} />
        ),
      },
      {
        id: 'labels',
        meta: {
          kind: 'tags',
          dropOrder: 1,
          label: t('attackSurface.external.col.labels', 'Labels'),
        },
        header: t('attackSurface.external.col.labels', 'Labels'),
        enableSorting: false,
        cell: ({ row }) => (
          <LabelChips
            labels={row.original.tags ?? []}
            onSave={
              canWriteAssets
                ? (tags) => saveRowLabels(row.original.id, row.original.tags ?? [], tags)
                : undefined
            }
          />
        ),
      },
      {
        id: 'last_seen',
        meta: {
          kind: 'datetime-recent',
          dropOrder: 2,
          label: t('attackSurface.external.col.lastSeen', 'Last seen'),
        },
        header: t('attackSurface.external.col.lastSeen', 'Last seen'),
        enableSorting: false,
        cell: ({ row }) =>
          row.original.lastSeen ? (
            <RelativeTime date={row.original.lastSeen} past />
          ) : (
            <EmptyCell />
          ),
      },
      {
        id: 'actions',
        meta: { kind: 'actions' },
        enableSorting: false,
        cell: ({ row }) => (
          <span onClick={(e) => e.stopPropagation()}>
            <DataTableRowActions
              title={row.original.name}
              label={t('common.rowActions.actionsFor', 'Actions for {name}', {
                name: row.original.name,
              })}
              actions={[
                {
                  label: t('attackSurface.external.action.open', 'Open'),
                  icon: Eye,
                  onClick: () => router.push(`/assets/${row.original.id}`),
                },
                {
                  label: t('attackSurface.external.action.edit', 'Edit'),
                  icon: Pencil,
                  onClick: () => openEdit(row.original),
                  permission: Permission.AssetsWrite,
                },
                {
                  label: t('attackSurface.external.action.delete', 'Delete'),
                  icon: Trash2,
                  onClick: () => setDeleteAsset(row.original),
                  destructive: true,
                  permission: Permission.AssetsDelete,
                },
              ]}
            />
          </span>
        ),
      },
    ],
    [router, openEdit, canWriteAssets, saveRowLabels, t]
  )

  const filtersActive =
    !!qParam || typeParam !== 'all' || riskParam !== 'all' || findingsParam !== 'all'

  const toolbarStart = (
    <>
      <FilterSelect
        label={t('attackSurface.external.form.type', 'Type')}
        value={typeParam}
        allValue="all"
        onChange={(v) => {
          setTypeParam(v)
          setPage(1)
        }}
        options={TYPE_VALUES.map((v) => ({ value: v, label: typeLabel(t, v) }))}
      />
      <FilterSelect
        label={t('attackSurface.external.col.risk', 'Risk')}
        value={riskParam}
        allValue="all"
        onChange={(v) => {
          setRiskParam(v)
          setPage(1)
        }}
        options={RISK_VALUES.map((v) => ({ value: v, label: riskLabel(t, v) }))}
      />
    </>
  )

  // The list's own actions (scan the page, export, refresh) live in its
  // toolbar; the page header keeps its one main action, Add asset. A phone
  // keeps the search wide: the three are one More there.
  const toolbarEnd = isPhone ? (
    <ActionMenu
      title={t('attackSurface.external.title', 'External attack surface')}
      label={t('common.table.phoneMore', 'More list actions')}
      items={[
        ...(can(Permission.ScansExecute)
          ? [
              {
                id: 'scan',
                label: t('attackSurface.external.scanPage', 'Scan this page'),
                icon: Radar,
                disabledReason:
                  assets.length === 0
                    ? t('attackSurface.external.scanNothing', 'No asset on this page to scan')
                    : undefined,
                onSelect: () => openScanDialog(assets),
              },
            ]
          : []),
        {
          id: 'export',
          label: t('attackSurface.external.export', 'Export'),
          icon: Download,
          onSelect: () => void handleExport(),
        },
        {
          id: 'refresh',
          label: t('attackSurface.external.refresh', 'Refresh'),
          icon: RefreshCw,
          onSelect: () => void refetchAssets(),
        },
      ]}
      trigger={
        <Button
          variant="outline"
          size="icon-sm"
          aria-label={t('common.table.phoneMore', 'More list actions')}
        >
          <MoreHorizontal className="h-4 w-4" aria-hidden />
        </Button>
      }
    />
  ) : (
    <>
      <Can permission={Permission.ScansExecute}>
        <ToolbarAction
          icon={Radar}
          label={t('attackSurface.external.scanPage', 'Scan this page')}
          onClick={() => openScanDialog(assets)}
          disabled={assets.length === 0}
        />
      </Can>
      <ToolbarAction
        icon={Download}
        label={t('attackSurface.external.export', 'Export')}
        onClick={() => void handleExport()}
      />
      <Button
        variant="outline"
        size="icon-sm"
        onClick={() => void refetchAssets()}
        aria-label={t('attackSurface.external.refresh', 'Refresh')}
      >
        <RefreshCw className="h-4 w-4" />
      </Button>
    </>
  )

  const formFields = (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="ext-name">{t('attackSurface.external.form.name', 'Name')}</Label>
          <Input
            id="ext-name"
            placeholder="api.example.com"
            value={formData.name}
            onChange={(e) => {
              setNameError(null)
              setFormData({ ...formData, name: e.target.value })
            }}
            {...fieldErrorProps('ext-name', nameError).control}
          />
          <FieldError {...fieldErrorProps('ext-name', nameError).message} />
        </div>
        {!editAsset && (
          <div className="space-y-2">
            <Label htmlFor="ext-type">{t('attackSurface.external.form.type', 'Type')}</Label>
            <Select
              value={formData.type}
              onValueChange={(v) => {
                setNameError(null)
                setFormData({ ...formData, type: v as FormState['type'] })
              }}
            >
              <SelectTrigger id="ext-type">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CREATE_TYPES.map((v) => (
                  <SelectItem key={v} value={v}>
                    {typeLabel(t, v)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}
      </div>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="space-y-2">
          <Label htmlFor="ext-parent">
            {t('attackSurface.external.form.parent', 'Parent domain')}
          </Label>
          <Input
            id="ext-parent"
            placeholder="example.com"
            value={formData.parentDomain}
            onChange={(e) => setFormData({ ...formData, parentDomain: e.target.value })}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="ext-ip">{t('attackSurface.external.form.ip', 'IP addresses')}</Label>
          <Input
            id="ext-ip"
            placeholder="203.0.113.10, 203.0.113.11"
            value={formData.ipAddresses}
            onChange={(e) => setFormData({ ...formData, ipAddresses: e.target.value })}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="ext-port">{t('attackSurface.external.form.port', 'Port')}</Label>
          <Input
            id="ext-port"
            type="number"
            placeholder="443"
            value={formData.port}
            onChange={(e) => setFormData({ ...formData, port: e.target.value })}
          />
        </div>
      </div>
      <div className="space-y-2">
        <Label htmlFor="ext-notes">{t('attackSurface.external.form.notes', 'Notes')}</Label>
        <Input
          id="ext-notes"
          placeholder={t('attackSurface.external.form.optional', 'Optional')}
          value={formData.notes}
          onChange={(e) => {
            setNotesError(null)
            setFormData({ ...formData, notes: e.target.value })
          }}
          {...fieldErrorProps('ext-notes', notesError).control}
        />
        <FieldError {...fieldErrorProps('ext-notes', notesError).message} />
      </div>
    </div>
  )

  return (
    <>
      <Main>
        <PageStack>
          <PageHeader
            title={t('attackSurface.external.title', 'External attack surface')}
            description={t(
              'attackSurface.external.description',
              'Every internet-facing asset, riskiest first.'
            )}
          >
            <Can permission={Permission.AssetsWrite}>
              <Button
                size="sm"
                onClick={() => {
                  setNameError(null)
                  setNotesError(null)
                  setIsCreateOpen(true)
                }}
              >
                <Plus className="h-4 w-4" />
                {t('attackSurface.external.addAsset', 'Add asset')}
              </Button>
            </Can>
          </PageHeader>

          <MetricStrip
            loading={metricsLoading}
            error={allCount.error ?? criticalCount.error ?? withFindingsCount.error}
            items={metrics}
            listFirst
          />

          {error && !isLoading ? (
            <ErrorState
              title={t('attackSurface.external.errorTitle', 'external assets')}
              error={error}
              onRetry={() => refetchAssets()}
            />
          ) : isLoading && assets.length === 0 ? (
            <div className="space-y-2">
              <Skeleton className="h-9 w-full max-w-sm" />
              {Array.from({ length: 8 }).map((_, i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : (
            <DataTable
              columns={columns}
              data={assets}
              getRowId={(a) => a.id}
              showSearch={false}
              search={{
                value: searchInput,
                onChange: setSearchInput,
                placeholder: t('attackSurface.external.search', 'Search assets…'),
              }}
              showColumnToggle={false}
              toolbarStart={toolbarStart}
              toolbarEnd={toolbarEnd}
              manualPagination
              rowCount={total}
              rowCountCapped={totalCapped}
              pagination={pagination}
              onPaginationChange={setPagination}
              pageSizeOptions={PAGE_SIZES}
              onRowClick={(a) => router.push(`/assets/${a.id}`)}
              pinActions
              emptyMessage={
                filtersActive
                  ? t('attackSurface.external.emptyFiltered', 'No internet-facing assets match')
                  : t('attackSurface.external.empty', 'No internet-facing assets yet')
              }
              emptyDescription={
                filtersActive
                  ? t(
                      'attackSurface.external.emptyFilteredDescription',
                      'Clear the search or filters to see every internet-facing asset.'
                    )
                  : t(
                      'attackSurface.external.emptyDescription',
                      'Assets appear here once a scan, import or the certificate monitor marks them public.'
                    )
              }
            />
          )}
        </PageStack>
      </Main>

      <Dialog open={isCreateOpen} onOpenChange={setIsCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('attackSurface.external.addTitle', 'Add external asset')}</DialogTitle>
            <DialogDescription>
              {t(
                'attackSurface.external.addDescription',
                'Add an internet-facing asset to monitor.'
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>{formFields}</DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setIsCreateOpen(false)} disabled={submitting}>
              {t('attackSurface.external.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleCreate} disabled={submitting}>
              {t('attackSurface.external.addAsset', 'Add asset')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!editAsset} onOpenChange={(open) => !open && setEditAsset(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {t('attackSurface.external.editTitle', 'Edit external asset')}
            </DialogTitle>
            <DialogDescription>
              {t(
                'attackSurface.external.editDescription',
                "Update the asset's name, address and notes."
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>{formFields}</DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditAsset(null)} disabled={submitting}>
              {t('attackSurface.external.cancel', 'Cancel')}
            </Button>
            <Button onClick={handleEdit} disabled={submitting}>
              {t('attackSurface.external.saveChanges', 'Save changes')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AssetDeleteDialogShared
        open={!!deleteAsset}
        onOpenChange={(open) => !open && setDeleteAsset(null)}
        assetName={deleteAsset?.name}
        typeName={t('assets.external.typeName', 'external asset')}
        findingCount={deleteAsset?.findingCount}
        onArchive={handleArchive}
        onConfirm={handleDelete}
      />

      <LazyScanAssetsDialog
        open={scanDialogOpen}
        onOpenChange={setScanDialogOpen}
        candidates={scanCandidates}
        title={t('attackSurface.external.scanTitle', 'Scan external assets')}
      />
    </>
  )
}
