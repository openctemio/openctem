'use client'

/**
 * /components/{id}: one package. Versions in use with upgrade advice, where
 * each version is used (with the paths that bring it in and the asset's
 * dependency graph), and its vulnerabilities.
 */

import { useMemo, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import {
  ArrowLeft,
  Boxes,
  ChevronRight,
  Copy,
  GitBranch,
  Globe,
  Layers,
  Network,
  Package,
  PackageX,
  Scale,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { Main, useBreadcrumbTitle } from '@/components/layout'
import { SignalChip } from '@/components/ui/signal-chip'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { getAssetTypeLabel } from '@/features/assets/lib/asset-type-icon'
import { useTranslation } from '@/context/i18n-provider'
import {
  DataTable,
  EmptyState,
  ErrorState,
  KeyValueList,
  MetricStrip,
  PageHeader,
  PageStack,
  type MetricStripItem,
  RelativeTime,
  RiskScoreBadge,
  SeverityBadge,
} from '@/features/shared'
import { TableSkeleton } from '@/components/list-page-parts'
import { technologyFindingsHref } from '@/features/assets/components/service-cells/open-findings-link'
import { assetDetailHref } from '@/features/findings/lib/asset-link'
import { useUrlFilter } from '@/hooks/use-url-param'
import {
  useComponent,
  useComponentUsages,
  useComponentVersions,
  useComponentVulnerabilities,
  useDependencyGraph,
  useDependencyPaths,
} from '../api/hooks'
import type { ComponentUsage, ComponentVersion } from '../api/types'
import {
  FixPill,
  KevPill,
  LicenseList,
  LicenseViolationChip,
  RelationshipPill,
  SeverityCountsCell,
  useScopeLabel,
} from './component-cells'
import { UpgradeAdvice } from './upgrade-advice'
import { DependencyGraphView } from './dependency-graph'
import { VexStatementsPanel } from './vex-statements-panel'
import { formatEpssScore } from '@/lib/epss'
import { safeHref } from '@/lib/safe-href'

type Tab = 'versions' | 'assets' | 'vulnerabilities' | 'vex'

export function ComponentDetailView({ id }: { id: string }) {
  const { t } = useTranslation()
  const { data: pkg, error, isLoading, mutate } = useComponent(id)
  // The trail ends with the package's name, not "Details".
  useBreadcrumbTitle(pkg?.name)
  const [tabParam, setTabParam] = useUrlFilter('tab', 'versions')
  const tab = (
    ['versions', 'assets', 'vulnerabilities', 'vex'].includes(tabParam) ? tabParam : 'versions'
  ) as Tab
  // The version the Where used tab is narrowed to lives in the URL, so a
  // reload or a shared link keeps it.
  const [versionParam, setVersionParam] = useUrlFilter('version', '')
  const { versions } = useComponentVersions(id)
  const versionFilter = versionParam ? versions.find((v) => v.id === versionParam) : undefined

  const copyPurl = async () => {
    if (!pkg) return
    try {
      await navigator.clipboard.writeText(pkg.purl)
      toast.success(t('components.detail.copied', 'Package URL copied'))
    } catch {
      toast.error(t('components.detail.copyFailed', 'Could not copy'))
    }
  }

  if (error) {
    const notFound = (error as { statusCode?: number })?.statusCode === 404
    return (
      <Main>
        {notFound ? (
          <EmptyState
            card
            icon={PackageX}
            title={t('components.detail.notFound', 'Component not found')}
            description={t(
              'components.detail.notFoundHint',
              'No asset you can see uses this package.'
            )}
            action={
              <Button variant="outline" asChild>
                <Link href="/components">{t('components.detail.back', 'All components')}</Link>
              </Button>
            }
          />
        ) : (
          <div className="space-y-4">
            <Button variant="ghost" size="sm" asChild>
              <Link href="/components">
                <ArrowLeft aria-hidden />
                {t('components.detail.back', 'All components')}
              </Link>
            </Button>
            <ErrorState
              title={t('components.detail.loadError', 'the component')}
              error={error}
              onRetry={() => void mutate()}
            />
          </div>
        )}
      </Main>
    )
  }

  const total = pkg?.open_vulnerabilities ?? 0
  const metrics: MetricStripItem[] = [
    {
      key: 'versions',
      onClick: () => setTabParam('versions'),
      label: t('components.col.versions', 'Versions'),
      value: pkg?.versions_in_use ?? 0,
    },
    {
      key: 'assets',
      onClick: () => setTabParam('assets'),
      label: t('components.col.assets', 'Assets'),
      value: pkg?.assets ?? 0,
      hint: t('components.col.assetsHint', '{direct} direct, {transitive} transitive uses', {
        direct: pkg?.direct_links ?? 0,
        transitive: pkg?.transitive_links ?? 0,
      }),
    },
    {
      key: 'vulns',
      onClick: () => setTabParam('vulnerabilities'),
      label: t('components.col.vulnerabilities', 'Open vulnerabilities'),
      value: total,
      tone: total ? 'warning' : 'default',
      detail: pkg ? <SeverityCountsCell counts={pkg.vulnerabilities} /> : undefined,
    },
    {
      key: 'findings',
      onClick: () => setTabParam('assets'),
      label: t('components.col.findings', 'Open findings'),
      value: pkg?.open_findings ?? 0,
    },
    {
      key: 'kev',
      onClick: () => setTabParam('vulnerabilities'),
      label: t('components.kpi.kev', 'Known exploited'),
      value: pkg?.kev ?? 0,
      tone: pkg?.kev ? 'danger' : 'default',
    },
  ]
  // No package health data: no tile, rather than a dash with an apology.
  if (pkg?.health?.latest_version) {
    metrics.push({
      key: 'latest',
      onClick: () => setTabParam('versions'),
      label: t('components.detail.latest', 'Latest version'),
      value: pkg.health.latest_version,
    })
  }

  return (
    <Main>
      <PageStack>
        <div className="flex flex-col gap-2">
          <Link
            href="/components"
            className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden />
            {t('components.detail.back', 'All components')}
          </Link>
          <PageHeader
            title={pkg?.name ?? '…'}
            description={
              pkg && (
                <div className="flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <SignalChip icon={Package}>{pkg.ecosystem}</SignalChip>
                    <SignalChip icon={pkg.global ? Globe : Boxes}>
                      {pkg.global
                        ? t('components.detail.public', 'Public package')
                        : t('components.detail.private', 'Seen in your inventory')}
                    </SignalChip>
                    <code className="break-all font-mono text-xs">{pkg.purl}</code>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      onClick={copyPurl}
                      aria-label={t('components.detail.copy', 'Copy the package URL')}
                    >
                      <Copy className="h-3.5 w-3.5" aria-hidden />
                    </Button>
                    {pkg.licenses.slice(0, 3).map((l) => (
                      <SignalChip key={l} icon={Scale} title={l}>
                        <span className="truncate">{l}</span>
                      </SignalChip>
                    ))}
                    {pkg.licenses.length > 3 && (
                      <span
                        className="text-xs text-muted-foreground"
                        title={pkg.licenses.join(', ')}
                      >
                        +{pkg.licenses.length - 3}
                      </span>
                    )}
                    <LicenseViolationChip count={pkg.license_violations} />
                    <KevPill count={pkg.kev} />
                    {pkg.fix_available && <FixPill available />}
                  </div>
                  {pkg.description && <p>{pkg.description}</p>}
                </div>
              )
            }
          >
            {pkg && (
              <div className="flex items-center gap-2">
                <span className="text-sm text-muted-foreground">
                  {t('components.col.risk', 'Risk')}
                </span>
                <RiskScoreBadge score={pkg.risk_score} scan={{ kind: 'unknown' }} />
              </div>
            )}
          </PageHeader>
        </div>

        {/* metric-error-ok: every figure comes from the loaded package; a failed read returned the error state above */}
        <MetricStrip loading={isLoading && !pkg} items={metrics} />
        {!!pkg?.not_in_use_findings && (
          <Button
            variant="link"
            size="inline"
            className="justify-start whitespace-normal text-start"
            onClick={() => setTabParam('vulnerabilities')}
          >
            <NotInUseText count={pkg.not_in_use_findings} />
          </Button>
        )}

        <Tabs value={tab} onValueChange={setTabParam}>
          <TabsList>
            <TabsTrigger value="versions">{t('components.tab.versions', 'Versions')}</TabsTrigger>
            <TabsTrigger value="assets">{t('components.tab.assets', 'Where used')}</TabsTrigger>
            <TabsTrigger value="vulnerabilities">
              {t('components.tab.vulnerabilities', 'Vulnerabilities')}
            </TabsTrigger>
            <TabsTrigger value="vex">{t('components.tab.vex', 'VEX')}</TabsTrigger>
          </TabsList>
          <TabsContent value="versions" className="mt-4">
            <VersionsTable
              id={id}
              onShowUsages={(v) => {
                setVersionParam(v.id)
                setTabParam('assets')
              }}
            />
          </TabsContent>
          <TabsContent value="assets" className="mt-4">
            <UsagesTable
              // Remount on a new version so the page starts again at 1.
              key={versionParam || 'all'}
              id={id}
              versionId={versionParam || undefined}
              versionLabel={versionFilter?.version}
              onClearVersion={() => setVersionParam('')}
            />
          </TabsContent>
          <TabsContent value="vulnerabilities" className="mt-4">
            <VulnerabilitiesTable id={id} />
          </TabsContent>
          <TabsContent value="vex" className="mt-4">
            <VexStatementsPanel productId={id} />
          </TabsContent>
        </Tabs>
      </PageStack>
    </Main>
  )
}

function VersionsTable({
  id,
  onShowUsages,
}: {
  id: string
  onShowUsages: (v: ComponentVersion) => void
}) {
  const { t } = useTranslation()
  const { versions, error, isLoading, mutate } = useComponentVersions(id)
  const columns = useMemo<ColumnDef<ComponentVersion>[]>(
    () => [
      {
        id: 'version',
        meta: { kind: 'name' },
        header: t('components.col.version', 'Version'),
        enableSorting: false,
        enableHiding: false,
        cell: ({ row }) => (
          <span className="font-mono text-sm">
            {row.original.version || t('components.version.unknown', 'unknown')}
          </span>
        ),
      },
      {
        id: 'assets',
        meta: { kind: 'number' },
        header: t('components.col.assets', 'Assets'),
        enableSorting: false,
        cell: ({ row }) => (
          <Button
            variant="link"
            className="h-auto p-0 tabular-nums"
            onClick={() => onShowUsages(row.original)}
          >
            {row.original.assets}
          </Button>
        ),
      },
      {
        id: 'vulnerabilities',
        meta: { kind: 'text' },
        header: t('components.col.vulnerabilities', 'Open vulnerabilities'),
        enableSorting: false,
        cell: ({ row }) => (
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityCountsCell counts={row.original.vulnerabilities} />
            <KevPill count={row.original.kev} />
          </div>
        ),
      },
      {
        id: 'upgrade',
        meta: { kind: 'text' },
        header: t('components.col.upgrade', 'Upgrade to'),
        enableSorting: false,
        cell: ({ row }) => <UpgradeAdvice advice={row.original.upgrade} />,
      },
      {
        id: 'license',
        meta: { kind: 'text' },
        header: t('components.col.license', 'License'),
        enableSorting: false,
        cell: ({ row }) => <LicenseList licenses={row.original.licenses} />,
      },
      {
        id: 'lastSeen',
        // Folds first on a narrow frame (a tablet): the phone card and a
        // wider table show it.
        meta: { kind: 'datetime-recent', dropOrder: 1 },
        header: t('components.col.lastSeen', 'Last seen'),
        enableSorting: false,
        cell: ({ row }) => <RelativeTime date={row.original.last_seen_at} past />,
      },
    ],
    [t, onShowUsages]
  )
  if (isLoading && !versions.length) return <TableSkeleton rows={4} />
  if (error && !versions.length) {
    return (
      <ErrorState
        title={t('components.versions.loadError', 'the versions')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!versions.length) {
    return (
      <EmptyState
        icon={Layers}
        title={t('components.versions.empty', 'No versions in use')}
        description={t(
          'components.versions.emptyHint',
          'No asset you can see has recorded a version of this package.'
        )}
      />
    )
  }
  // A version on a phone: the version and when it was last seen on the title
  // line, the rest as labelled facts.
  const mobileRow = (v: ComponentVersion) => (
    <div className="flex flex-col gap-2 px-3 py-3">
      <div className="flex items-baseline justify-between gap-2">
        <span className="font-mono text-sm font-medium">
          {v.version || t('components.version.unknown', 'unknown')}
        </span>
        <span className="shrink-0 text-sm text-muted-foreground">
          <RelativeTime date={v.last_seen_at} past />
        </span>
      </div>
      <KeyValueList
        size="meta"
        className="grid-cols-[minmax(5rem,max-content)_minmax(0,1fr)]"
        items={[
          {
            key: 'assets',
            label: t('components.col.assets', 'Assets'),
            // A text link: the kit button's 36px phone height pushed the
            // value a line below its label.
            value: (
              <button
                type="button"
                className="tabular-nums text-primary underline-offset-4 hover:underline"
                onClick={() => onShowUsages(v)}
              >
                {v.assets}
              </button>
            ),
          },
          {
            key: 'vulnerabilities',
            label: t('components.col.vulnerabilities', 'Open vulnerabilities'),
            value: (
              <span className="flex flex-wrap items-center gap-1.5">
                <SeverityCountsCell counts={v.vulnerabilities} />
                <KevPill count={v.kev} />
              </span>
            ),
          },
          ...(v.upgrade
            ? [
                {
                  key: 'upgrade',
                  label: t('components.col.upgrade', 'Upgrade to'),
                  value: <UpgradeAdvice advice={v.upgrade} />,
                },
              ]
            : []),
          {
            key: 'license',
            label: t('components.col.license', 'License'),
            value: <LicenseList licenses={v.licenses} />,
          },
        ]}
      />
    </div>
  )

  // The shared table: phone cards below md (a six-column table cut its
  // headers at phone width), no toolbar (nothing to search or arrange).
  return (
    <div className="space-y-2">
      <DataTable
        columns={columns}
        data={versions}
        mobileRow={mobileRow}
        getRowId={(v) => v.id}
        showToolbar={false}
        showSearch={false}
        showColumnToggle={false}
        pageSize={25}
      />
      {versions.some((v) => v.upgrade) && (
        <p className="text-xs text-muted-foreground">
          {t(
            'components.upgrade.basis',
            'Based on the fixes that were published, not on affected version ranges.'
          )}
        </p>
      )}
    </div>
  )
}

function UsagesTable({
  id,
  versionId,
  versionLabel,
  onClearVersion,
}: {
  id: string
  versionId?: string
  versionLabel?: string
  onClearVersion: () => void
}) {
  const { t } = useTranslation()
  const scopeLabel = useScopeLabel()
  const [page, setPage] = useState(1)
  const [perPage, setPerPage] = useState(25)
  const [expanded, setExpanded] = useState<string | null>(null)
  const [graphFor, setGraphFor] = useState<ComponentUsage | null>(null)
  const { data, error, isLoading, mutate } = useComponentUsages(id, {
    version_id: versionId,
    page,
    per_page: perPage,
  })

  return (
    <div className="space-y-3">
      {versionId && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {t('components.usages.versionFilter', 'Version {version}', {
            version: versionLabel ?? versionId,
          })}
          <Button variant="ghost" size="sm" onClick={onClearVersion}>
            {t('components.usages.allVersions', 'Show all versions')}
          </Button>
        </div>
      )}
      {isLoading && !data ? (
        <TableSkeleton rows={4} />
      ) : error && !data ? (
        <ErrorState
          title={t('components.usages.loadError', 'where this package is used')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : data && data.total === 0 ? (
        <EmptyState
          icon={Layers}
          title={t('components.usages.empty', 'Not used on any asset you can see')}
          description={
            versionId
              ? t(
                  'components.usages.emptyVersionHint',
                  'No asset uses this version. Show all versions to see the rest.'
                )
              : undefined
          }
        />
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8" />
                <TableHead>{t('components.col.asset', 'Asset')}</TableHead>
                <TableHead>{t('components.col.version', 'Version')}</TableHead>
                <TableHead>{t('components.col.dependency', 'Dependency')}</TableHead>
                <TableHead>{t('components.col.scope', 'Scope')}</TableHead>
                <TableHead>{t('components.col.location', 'Manifest')}</TableHead>
                <TableHead>{t('components.col.findings', 'Open findings')}</TableHead>
                <TableHead className="text-end">{t('components.col.actions', 'Actions')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(data?.data ?? []).map((u) => {
                const open = expanded === u.id
                return (
                  <UsageRow
                    key={u.id}
                    usage={u}
                    open={open}
                    onToggle={() => setExpanded(open ? null : u.id)}
                    onGraph={() => setGraphFor(u)}
                    scopeLabel={String(scopeLabel(u.scope))}
                  />
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {data && data.total > 0 && (
        <PageControls
          page={page}
          perPage={perPage}
          total={data.total}
          onPage={setPage}
          onPerPage={(n) => {
            setPerPage(n)
            setPage(1)
          }}
        />
      )}
      <Dialog open={!!graphFor} onOpenChange={(o) => !o && setGraphFor(null)}>
        <DialogContent size="xl">
          <DialogHeader>
            <DialogTitle>
              {t('components.graph.title', 'Dependencies of {asset}', {
                asset: graphFor?.asset_name ?? '',
              })}
            </DialogTitle>
            <DialogDescription>
              {t(
                'components.graph.description',
                'Centered on {name} {version}: the packages that bring it in and the ones it brings in.',
                {
                  name: graphFor?.name ?? '',
                  version: graphFor?.version ?? '',
                }
              )}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>{graphFor && <AssetGraph usage={graphFor} />}</DialogBody>
        </DialogContent>
      </Dialog>
    </div>
  )
}

/** The open findings of a use, with the conditions its number has: vulnerabilities, none held for checking. */
function usageFindingsHref(u: ComponentUsage): string {
  return `${technologyFindingsHref(u.asset_id, [u.version_id])}&finding_type=vulnerability&verification_state_not=held`
}

function UsageRow({
  usage: u,
  open,
  onToggle,
  onGraph,
  scopeLabel,
}: {
  usage: ComponentUsage
  open: boolean
  onToggle: () => void
  onGraph: () => void
  scopeLabel: string
}) {
  const { t } = useTranslation()
  return (
    <>
      <TableRow>
        <TableCell>
          <Button
            variant="ghost"
            size="icon-sm"
            className="p-0"
            aria-expanded={open}
            aria-label={t('components.usages.paths', 'Show how this package is brought in')}
            onClick={onToggle}
          >
            <ChevronRight
              className={`h-4 w-4 transition-transform ${open ? 'rotate-90' : ''}`}
              aria-hidden
            />
          </Button>
        </TableCell>
        <TableCell>
          <Link href={assetDetailHref(u.asset_id)} className="font-medium hover:underline">
            {u.asset_name}
          </Link>
          <div className="text-xs text-muted-foreground">{getAssetTypeLabel(u.asset_type, t)}</div>
        </TableCell>
        <TableCell className="font-mono text-sm">{u.version}</TableCell>
        <TableCell>
          <RelationshipPill relationship={u.relationship} />
          {u.depth != null && u.depth > 0 && (
            <span className="ms-1 text-xs text-muted-foreground">
              {t('components.usages.depth', 'depth {depth}', { depth: u.depth })}
            </span>
          )}
        </TableCell>
        <TableCell className="text-sm">{scopeLabel}</TableCell>
        <TableCell className="max-w-[16rem] truncate font-mono text-xs" title={u.location}>
          {u.location || '—'}
        </TableCell>
        <TableCell className="tabular-nums">
          {u.open_findings > 0 ? (
            <Link
              href={safeHref(usageFindingsHref(u)) ?? '/findings'}
              className="font-medium underline underline-offset-4"
              aria-label={t(
                'components.usages.openFindings',
                '{count, plural, one {# open finding} other {# open findings}} on {asset}',
                { count: u.open_findings, asset: u.asset_name }
              )}
            >
              {u.open_findings}
            </Link>
          ) : (
            u.open_findings
          )}
        </TableCell>
        <TableCell className="text-end">
          <Button variant="ghost" size="sm" onClick={onGraph}>
            <Network className="me-1.5 h-4 w-4" aria-hidden />
            {t('components.usages.graph', 'Graph')}
          </Button>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow>
          <TableCell />
          <TableCell colSpan={7}>
            <UsagePaths usage={u} />
          </TableCell>
        </TableRow>
      )}
    </>
  )
}

function UsagePaths({ usage }: { usage: ComponentUsage }) {
  const { t } = useTranslation()
  const { paths, error, isLoading, mutate } = useDependencyPaths(usage.asset_id, usage.version_id)
  if (isLoading)
    return <p className="text-sm text-muted-foreground">{t('common.loading', 'Loading…')}</p>
  if (error) {
    return (
      <ErrorState
        title={t('components.usages.pathsLoadError', 'the dependency paths')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (!paths.length || paths.every((p) => p.length <= 1)) {
    return (
      <p className="text-sm text-muted-foreground">
        {usage.relationship === 'direct'
          ? t(
              'components.usages.noPaths',
              'Declared directly by the project (no parent package recorded).'
            )
          : usage.relationship === 'transitive'
            ? t(
                'components.usages.noPathsTransitive',
                'Brought in by another package. The report does not say which one.'
              )
            : t(
                'components.usages.noPathsUnknown',
                'Unknown: the report does not say how the packages depend on each other.'
              )}
      </p>
    )
  }
  return (
    <ul className="space-y-1.5">
      {paths.map((path, i) => (
        <li key={i} className="flex flex-wrap items-center gap-1 text-sm">
          <GitBranch className="me-1 h-3.5 w-3.5 text-muted-foreground" aria-hidden />
          {path.map((n, j) => (
            <span key={n.id} className="inline-flex items-center gap-1">
              {j > 0 && <ChevronRight className="h-3 w-3 text-muted-foreground" aria-hidden />}
              <Link href={`/components/${n.component_id}`} className="hover:underline">
                {n.name}
                <span className="ms-0.5 font-mono text-xs text-muted-foreground">{n.version}</span>
              </Link>
            </span>
          ))}
        </li>
      ))}
    </ul>
  )
}

function AssetGraph({ usage }: { usage: ComponentUsage }) {
  const { t } = useTranslation()
  const { graph, error, isLoading, mutate } = useDependencyGraph(usage.asset_id, usage.version_id)
  if (error && !graph) {
    return (
      <ErrorState
        title={t('components.graph.loadError', 'the dependency graph')}
        error={error}
        onRetry={() => void mutate()}
      />
    )
  }
  if (isLoading || !graph)
    return <p className="text-sm text-muted-foreground">{t('common.loading', 'Loading…')}</p>
  return <DependencyGraphView graph={graph} focusVersionId={usage.version_id} />
}

/** Findings that are still open where the package is gone. */
function NotInUseText({ count }: { count: number }) {
  const { t } = useTranslation()
  return t(
    'components.notInUse.findings',
    '{count, plural, one {# finding} other {# findings}} still open on assets that no longer use this package, re-check needed',
    { count }
  )
}

function VulnerabilitiesTable({ id }: { id: string }) {
  const { t } = useTranslation()
  const [page, setPage] = useState(1)
  const [perPage, setPerPage] = useState(25)
  const [includeResolved, setIncludeResolved] = useState(false)
  const { data, error, isLoading, mutate } = useComponentVulnerabilities(id, {
    include_resolved: includeResolved,
    page,
    per_page: perPage,
  })
  if (isLoading && !data) return <TableSkeleton rows={4} />
  return (
    <div className="space-y-3">
      <div className="inline-flex items-center gap-2 text-sm">
        <Checkbox
          id="components-include-resolved"
          checked={includeResolved}
          onCheckedChange={(checked) => {
            setIncludeResolved(checked === true)
            setPage(1)
          }}
        />
        <Label htmlFor="components-include-resolved" className="font-normal">
          {t('components.vulns.includeResolved', 'Include closed findings')}
        </Label>
      </div>
      {error && !data ? (
        <ErrorState
          title={t('components.vulns.loadError', 'the vulnerabilities')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : data && data.total === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title={t(
            'components.vulns.empty',
            'No vulnerabilities recorded for this package on the assets you can see.'
          )}
        />
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('components.col.vulnerability', 'Vulnerability')}</TableHead>
                <TableHead>{t('components.col.severity', 'Severity')}</TableHead>
                <TableHead>{t('components.col.affected', 'Affected versions')}</TableHead>
                <TableHead>{t('components.col.fixedIn', 'Fixed in')}</TableHead>
                <TableHead>{t('components.col.assets', 'Assets')}</TableHead>
                <TableHead>{t('components.col.findings', 'Open findings')}</TableHead>
                <TableHead>{t('components.col.vex', 'VEX')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(data?.data ?? []).map((v, i) => (
                <TableRow key={v.vulnerability_id || v.advisory_id || i}>
                  <TableCell>
                    {v.vulnerability_id ? (
                      <Link
                        href={`/findings?vulnerability_id=${encodeURIComponent(v.vulnerability_id)}`}
                        className="font-medium hover:underline"
                      >
                        {v.cve_id || v.advisory_id || v.title}
                      </Link>
                    ) : (
                      <span className="font-medium">{v.cve_id || v.advisory_id || v.title}</span>
                    )}
                    <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      {v.cvss_score != null && <span>CVSS {v.cvss_score.toFixed(1)}</span>}
                      {v.epss_score != null && <span>EPSS {formatEpssScore(v.epss_score)}</span>}
                      {v.in_cisa_kev && <KevPill count={1} />}
                    </div>
                  </TableCell>
                  <TableCell>
                    <SeverityBadge
                      severity={v.severity as Parameters<typeof SeverityBadge>[0]['severity']}
                    />
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {v.affected_versions.join(', ') || '—'}
                  </TableCell>
                  <TableCell className="font-mono text-xs">
                    {v.fixed_versions.join(', ') || '—'}
                  </TableCell>
                  <TableCell className="tabular-nums">{v.affected_assets_count}</TableCell>
                  <TableCell className="tabular-nums">
                    {v.open_finding_count}
                    {v.not_in_use_findings > 0 && (
                      <p className="text-xs text-muted-foreground">
                        <NotInUseText count={v.not_in_use_findings} />
                      </p>
                    )}
                  </TableCell>
                  <TableCell className="text-xs">{v.vex_status || '—'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {data && data.total > perPage && (
        <PageControls
          page={page}
          perPage={perPage}
          total={data.total}
          onPage={setPage}
          onPerPage={(n) => {
            setPerPage(n)
            setPage(1)
          }}
        />
      )}
    </div>
  )
}

/** Page controls for the plain tables of this page. */
function PageControls({
  page,
  perPage,
  total,
  onPage,
  onPerPage,
}: {
  page: number
  perPage: number
  total: number
  onPage: (p: number) => void
  onPerPage: (n: number) => void
}) {
  const { t } = useTranslation()
  const pages = Math.max(1, Math.ceil(total / perPage))
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
      <span className="text-muted-foreground">
        {t('components.pager.summary', 'Page {page} of {pages} ({total} rows)', {
          page,
          pages,
          total,
        })}
      </span>
      <div className="flex items-center gap-2">
        <Select value={String(perPage)} onValueChange={(v) => onPerPage(Number(v))}>
          <SelectTrigger
            className="w-auto min-w-16"
            aria-label={t('components.pager.perPage', 'Rows per page')}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {[25, 50, 100].map((n) => (
              <SelectItem key={n} value={String(n)}>
                {n}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          {t('components.pager.previous', 'Previous')}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={page >= pages}
          onClick={() => onPage(page + 1)}
        >
          {t('components.pager.next', 'Next')}
        </Button>
      </div>
    </div>
  )
}
