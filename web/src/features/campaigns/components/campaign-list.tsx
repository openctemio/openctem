'use client'

/**
 * Campaigns (research 568): one list of the Test and Fix campaigns the person
 * may see, newest first. Tabs Active, Planned and Closed are stage groups;
 * Kind, Type and the search narrow the rows. Tab, kind and type live in the
 * URL; with no tab there, the first one with a campaign opens. A row opens the campaign's own page; everything a campaign can do
 * (phase steps, export, archive, delete) lives there.
 *
 * Access: GET /api/v1/campaigns reads each kind through its own rule and says
 * which kinds the caller may list (`kinds`); the filters and the New campaign
 * choices offer only those, and creating needs the kind's write permission
 * (checked again by its create route).
 */

import { useCallback, useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import type { ColumnDef } from '@tanstack/react-table'
import { Flag, Plus } from 'lucide-react'
import Link from '@/components/link'
import { Tag } from '@/components/ui/tag'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsCount, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions'
import { ApiClientError } from '@/lib/api/error-handler'
import { DataTable, FilterSelect, PageHeader, PageStack } from '@/features/shared'
import { EmptyCell } from '@/features/shared/components/empty-cell'
import { EmptyState } from '@/features/shared/components/empty-state'
import { NoAccessState } from '@/features/shared/components/no-access-state'
import { ProgressCell } from '@/features/shared/components/progress-cell'
import { RowNameLink } from '@/features/shared/components/row-name-link'
import { useUrlFilter } from '@/hooks/use-url-param'
import { useSearchQuery } from '@/hooks/use-search-query'
import { formatPercent } from '@/lib/format-metric'
import { safeInternalHref } from '@/lib/safe-href'
import {
  CAMPAIGN_KINDS,
  CAMPAIGN_TABS,
  CAMPAIGN_TYPES,
  campaignDetailHref,
  useCampaignTabCounts,
  useCampaigns,
  type CampaignKind,
  type CampaignListItem,
  type CampaignTab,
} from '../api/campaigns-api'
import { useKindLabel, useTypeLabel } from '../lib/labels'
import { CampaignKindBadge } from './campaign-kind-badge'
import { CampaignStageChip } from './campaign-stage-chip'
import { CampaignWindow } from './campaign-window'
import { NewCampaignDialog } from './new-campaign-dialog'

/**
 * The first tab, in tab order, that holds a campaign (Active when none does).
 * Undefined while a count that decides it is on its way.
 */
function firstTabWithCampaigns(
  counts: Partial<Record<CampaignTab, number | null>>
): CampaignTab | undefined {
  for (const key of CAMPAIGN_TABS) {
    const count = counts[key]
    if (count === undefined) return undefined
    if (count === null || count > 0) return key
  }
  return 'active'
}

const WRITE: Record<CampaignKind, string> = {
  test: Permission.PentestCampaignsWrite,
  fix: Permission.RemediationWrite,
}

const asKind = (v: string): CampaignKind | '' =>
  (CAMPAIGN_KINDS as readonly string[]).includes(v) ? (v as CampaignKind) : ''

function CampaignProgress({ campaign }: { campaign: CampaignListItem }) {
  const { t } = useTranslation()
  if (campaign.progress == null)
    // Held back from a campaign client only; the team simply has no findings yet.
    return (
      <EmptyCell
        title={
          campaign.my_role === 'client'
            ? t('campaigns.progress.hidden', 'Not shown to you')
            : t('campaigns.progress.noFindings', 'No findings yet')
        }
      />
    )
  const pct = Math.round(campaign.progress)
  const label = t('campaigns.progress.label', '{percent} done', {
    percent: formatPercent(campaign.progress),
  })
  return (
    <ProgressCell
      parts={[{ value: pct, tone: campaign.stage === 'closed' ? 'success' : 'info' }]}
      max={100}
      caption={
        campaign.kind === 'fix' && campaign.open_items
          ? t('campaigns.progress.openTasks', '{percent}, {count} open tasks', {
              percent: formatPercent(campaign.progress),
              count: campaign.open_items,
            })
          : formatPercent(campaign.progress)
      }
      label={label}
    />
  )
}

export function CampaignList() {
  const { t } = useTranslation()
  const router = useRouter()
  const { hasPermission } = usePermissions()
  const kindLabel = useKindLabel()
  const typeLabel = useTypeLabel()

  const [tabParam, setTabParam] = useUrlFilter('tab', '')
  const named = CAMPAIGN_TABS.find((k) => k === tabParam)
  const [picked, setPicked] = useState<CampaignTab>()
  const tab: CampaignTab = named ?? picked ?? 'active'
  const [kindParam, setKindParam] = useUrlFilter('kind', '')
  const kind = asKind(kindParam)
  const [typeParam, setTypeParam] = useUrlFilter('type', '')
  const [search, setSearch] = useState('')
  const searchTerm = useSearchQuery(search).term
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 25 })
  const [createOpen, setCreateOpen] = useState(false)
  const firstPage = useCallback(
    () => setPagination((p) => ({ ...p, pageIndex: 0 })),
    [setPagination]
  )

  // A type key is kept only when it belongs to the chosen kind.
  const type =
    typeParam &&
    (kind ? CAMPAIGN_TYPES[kind] : Object.values(CAMPAIGN_TYPES).flat()).includes(typeParam)
      ? typeParam
      : ''
  const filters = { kind, types: type ? [type] : [], search: searchTerm }

  const { data, error, isLoading, mutate } = useCampaigns({
    ...filters,
    tab,
    page: pagination.pageIndex + 1,
    perPage: pagination.pageSize,
  })
  // Active was read as a list and found empty before another tab opened by
  // itself: its count is not asked for again, for the same filters.
  const filtersKey = JSON.stringify(filters)
  const [emptyActiveFor, setEmptyActiveFor] = useState<string>()
  const counts = useCampaignTabCounts(
    filters,
    tab,
    data?.total,
    !named && emptyActiveFor === filtersKey ? { active: 0 } : undefined
  )
  const firstWithItems = named || picked ? undefined : firstTabWithCampaigns(counts)
  if (firstWithItems) {
    setPicked(firstWithItems)
    if (firstWithItems !== 'active' && counts.active === 0) setEmptyActiveFor(filtersKey)
  }
  // Until it is known which tab opens, none claims to be empty.
  const undecided = !named && !picked && !firstWithItems && data?.total === 0
  const rows = useMemo(() => data?.data ?? [], [data])
  const kinds = useMemo(() => data?.kinds ?? [], [data])
  const creatable = useMemo(
    () => kinds.filter((k) => hasPermission(WRITE[k])),
    [kinds, hasPermission]
  )
  const denied = error instanceof ApiClientError && error.statusCode === 403 && !data

  const typeKeys = useMemo(
    () => (kind ? CAMPAIGN_TYPES[kind] : kinds.flatMap((k) => CAMPAIGN_TYPES[k])),
    [kind, kinds]
  )

  const columns = useMemo<ColumnDef<CampaignListItem>[]>(
    () => [
      {
        accessorKey: 'name',
        header: t('campaigns.columns.campaign', 'Campaign'),
        meta: { kind: 'name', pin: 'start', label: t('campaigns.columns.campaign', 'Campaign') },
        enableSorting: false,
        cell: ({ row }) => (
          <RowNameLink
            href={campaignDetailHref(row.original.kind, row.original.id)}
            onOpen={() => router.push(campaignDetailHref(row.original.kind, row.original.id))}
            slot="campaign-name"
          >
            {row.original.name}
          </RowNameLink>
        ),
      },
      {
        accessorKey: 'type',
        header: t('campaigns.columns.type', 'Type'),
        enableSorting: false,
        meta: {
          kind: 'status',
          dropOrder: 3,
          label: t('campaigns.columns.type', 'Type'),
        },
        cell: ({ row }) => <Tag variant="plain" label={typeLabel(row.original.type)} />,
      },
      {
        accessorKey: 'kind',
        header: t('campaigns.columns.kind', 'Kind'),
        enableSorting: false,
        meta: { kind: 'status', label: t('campaigns.columns.kind', 'Kind') },
        cell: ({ row }) => <CampaignKindBadge kind={row.original.kind} />,
      },
      {
        accessorKey: 'stage',
        header: t('campaigns.columns.stage', 'Stage'),
        enableSorting: false,
        meta: { kind: 'status', label: t('campaigns.columns.stage', 'Stage') },
        cell: ({ row }) => (
          <CampaignStageChip kind={row.original.kind} stage={row.original.stage} />
        ),
      },
      {
        id: 'window',
        header: t('campaigns.columns.window', 'Window'),
        enableSorting: false,
        meta: { kind: 'status', label: t('campaigns.columns.window', 'Window') },
        cell: ({ row }) => <CampaignWindow campaign={row.original} />,
      },
      {
        id: 'progress',
        header: t('campaigns.columns.progress', 'Progress'),
        enableSorting: false,
        meta: { kind: 'text', dropOrder: 1, label: t('campaigns.columns.progress', 'Progress') },
        cell: ({ row }) => <CampaignProgress campaign={row.original} />,
      },
      {
        id: 'lead',
        header: t('campaigns.columns.lead', 'Lead'),
        enableSorting: false,
        meta: { kind: 'owner', dropOrder: 2, label: t('campaigns.columns.lead', 'Lead') },
        cell: ({ row }) =>
          row.original.lead_name ? (
            <span className="block truncate" title={row.original.lead_name}>
              {row.original.lead_name}
            </span>
          ) : (
            <EmptyCell title={t('campaigns.lead.none', 'No lead')} />
          ),
      },
    ],
    [t, typeLabel, router]
  )

  const filtered = !!kind || !!type || search.trim() !== ''
  const clearFilters = () => {
    setSearch('')
    setKindParam('')
    setTypeParam('')
    firstPage()
  }

  const newButton =
    creatable.length > 0 ? (
      <Button size="sm" iconOnlyBelow="sm" onClick={() => setCreateOpen(true)}>
        <Plus className="h-4 w-4 sm:me-2" aria-hidden />
        <span className="sr-only sm:not-sr-only">{t('campaigns.new.button', 'New campaign')}</span>
      </Button>
    ) : null

  const tabLabel: Record<CampaignTab, string> = {
    active: t('campaigns.tabs.active', 'Active'),
    planned: t('campaigns.tabs.planned', 'Planned'),
    closed: t('campaigns.tabs.closed', 'Closed'),
  }
  const nothingYet: Record<CampaignTab, string> = {
    active: t('campaigns.empty.active', 'No campaign is running'),
    planned: t('campaigns.empty.planned', 'No campaign is planned'),
    closed: t('campaigns.empty.closed', 'No closed campaigns yet'),
  }

  return (
    <Main>
      <PageStack>
        <PageHeader
          title={t('campaigns.title', 'Campaigns')}
          description={t(
            'campaigns.description',
            'Work with a goal and an end date: test or fix a part of your estate.'
          )}
        >
          {newButton}
        </PageHeader>

        {denied ? (
          <NoAccessState
            title={t('campaigns.title', 'Campaigns')}
            permission={Permission.PentestCampaignsRead}
          />
        ) : (
          <Tabs
            value={tab}
            onValueChange={(v) => {
              setTabParam(v)
              firstPage()
            }}
          >
            <TabsList aria-label={t('campaigns.tabs.label', 'Campaign stage')}>
              {CAMPAIGN_TABS.map((key) => (
                <TabsTrigger key={key} value={key} data-testid={`campaigns-tab-${key}`}>
                  {tabLabel[key]}
                  <TabsCount value={counts[key] || null} />
                </TabsTrigger>
              ))}
            </TabsList>
            <TabsContent value={tab}>
              <DataTable
                columns={columns}
                // Type says nearly what Kind says: Kind stays under Display and as a filter.
                initialColumnVisibility={{ kind: false }}
                data={rows}
                search={{
                  value: search,
                  onChange: (v) => {
                    setSearch(v)
                    firstPage()
                  },
                  placeholder: t('campaigns.search', 'Search campaigns…'),
                }}
                toolbarStart={
                  <>
                    {kinds.length > 1 && (
                      <FilterSelect<CampaignKind>
                        label={t('campaigns.filters.kind', 'Kind')}
                        value={kind}
                        options={kinds.map((k) => ({ value: k, label: kindLabel(k) }))}
                        onChange={(next) => {
                          setKindParam(next)
                          firstPage()
                        }}
                      />
                    )}
                    <FilterSelect<string>
                      label={t('campaigns.filters.type', 'Type')}
                      value={type}
                      options={typeKeys.map((k) => ({ value: k, label: typeLabel(k) }))}
                      onChange={(next) => {
                        setTypeParam(next)
                        firstPage()
                      }}
                    />
                  </>
                }
                isLoading={isLoading || undecided}
                error={error && !data ? error : undefined}
                errorTitle={t('campaigns.errorTitle', 'campaigns')}
                onRetry={() => void mutate()}
                isFiltered={filtered}
                onClearFilters={clearFilters}
                emptyState={{
                  nothingYet: (
                    <EmptyState
                      icon={Flag}
                      title={nothingYet[tab]}
                      description={t(
                        'campaigns.empty.description',
                        'You see the campaigns you are on and those in your data.'
                      )}
                      action={tab === 'closed' ? undefined : newButton}
                      card
                    />
                  ),
                  noMatch: {
                    title: t('campaigns.empty.noMatch', 'No campaigns match these filters'),
                    hint: t(
                      'campaigns.empty.noMatchHint',
                      'Try removing a filter or clearing them all.'
                    ),
                  },
                }}
                manualPagination
                rowCount={data?.total ?? 0}
                pageCount={data ? Math.max(1, data.total_pages) : 1}
                pagination={pagination}
                onPaginationChange={setPagination}
                getRowId={(r) => `${r.kind}:${r.id}`}
                onRowClick={(r) => router.push(campaignDetailHref(r.kind, r.id))}
                paginationNoun={t('campaigns.noun', 'campaigns')}
                mobileRow={(c) => (
                  <div data-slot="campaign-card" className="flex min-w-0 flex-col gap-1 px-3 py-3">
                    <div className="flex min-w-0 items-start gap-2">
                      <Link
                        href={safeInternalHref(campaignDetailHref(c.kind, c.id)) ?? '#'}
                        prefetch={false}
                        onClick={(e) => e.stopPropagation()}
                        className="line-clamp-2 min-w-0 flex-1 text-body font-medium break-words hover:underline"
                        title={c.name}
                      >
                        {c.name}
                      </Link>
                      <CampaignKindBadge kind={c.kind} className="shrink-0" />
                    </div>
                    <span className="text-meta truncate text-muted-foreground">
                      {typeLabel(c.type)}
                      {c.lead_name ? `, ${c.lead_name}` : ''}
                    </span>
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <CampaignStageChip kind={c.kind} stage={c.stage} className="shrink-0" />
                      {(c.start_date || c.end_date) && (
                        <span className="text-meta">
                          <CampaignWindow campaign={c} />
                        </span>
                      )}
                    </div>
                  </div>
                )}
              />
            </TabsContent>
          </Tabs>
        )}
      </PageStack>

      <NewCampaignDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        kinds={creatable}
        initialKind={kind || undefined}
        onCreated={(k, id) => {
          void mutate()
          router.push(campaignDetailHref(k, id))
        }}
      />
    </Main>
  )
}
