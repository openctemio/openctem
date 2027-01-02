'use client'

/**
 * The `/` dashboard (api docs/architecture/dashboards.md): one renderer for
 * every stored dashboard, a switcher between the organization's dashboards
 * and the viewer's own, the scope badge and the freshness line under the
 * name, Refresh now, the schedule, and the dashboard's actions. Every figure comes from the
 * dashboard's stored snapshot; the server decides whose numbers they are.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'next/navigation'
import dynamic from 'next/dynamic'
import { useSWRConfig } from 'swr'
import {
  Copy,
  LayoutGrid,
  MoreHorizontal,
  Pencil,
  Plus,
  SlidersHorizontal,
  Star,
  Trash2,
  X,
} from 'lucide-react'
import { toast } from 'sonner'
import Link from '@/components/link'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Main } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { ActionMenu, type ActionMenuEntry } from '@/components/ui/action-menu'
import { useIsBelowSm } from '@/hooks/use-mobile'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { OutOfScopeLine } from '@/features/shared/components/out-of-scope-line'
import { CurrentOpenFindings } from '@/features/dashboard/components/current-open-findings'
import { EmptyState, ErrorState, PageHeader, PageStack } from '@/features/shared'
import { useDiscardPrompt } from '@/features/shared/components/forms'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, usePermissions } from '@/lib/permissions'
import {
  DASHBOARDS_KEY,
  addFlowPanel,
  createDashboard,
  fetchMyDashboards,
  deleteDashboard,
  duplicateOrgDashboard,
  setDashboardSchedule,
  setDefaultDashboard,
  setOrgDefaultDashboard,
  undoFlowPanel,
  updateDashboard,
  useDashboardHome,
  useMyDashboards,
  useOrgDashboards,
  useRevalidateAllDashboards,
} from '../api/use-dashboards-api'
import type { Dashboard, DashboardRefreshSchedule } from '../api/dashboards.types'
import { dashboardDataKey, refreshDashboard, useDashboardData } from '../api/widget-data'
import { uniqueDashboardName } from '../lib/unique-name'
import {
  DEFAULT_TEMPLATE,
  templateByKey,
  templateDescriptionKey,
  templateLayout,
  templateNameKey,
} from '../templates'
import { DASHBOARD_CHOICE_KEY, parseRef, pickLanding, refKey, type DashboardRef } from '../landing'
import {
  layoutHintFor,
  readLayoutHintDismissed,
  withTemplateWidgets,
  writeLayoutHintDismissed,
} from '../layout-hint'
import { flowPanelEligible } from '../lib/flow-panel'
import { metricNameKey } from '../metrics'
import {
  DashboardDataNotice,
  DashboardFirstBuild,
  DashboardFreshness,
  hasDataNotice,
  isFirstBuild,
  RefreshButton,
  scheduleSubmenu,
} from './dashboard-freshness'
import { DashboardSwitcher, DashboardSwitcherPending } from './dashboard-switcher'
import { DashboardView } from './dashboard-view'
import { saveConflictOf } from './save-conflict'
import { loadPart } from '@/lib/deployment-skew'

export function DashboardSkeleton() {
  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4" aria-busy="true">
      {Array.from({ length: 8 }, (_, i) => (
        <Skeleton key={i} className="h-32" />
      ))}
    </div>
  )
}

// The editor (drag and drop kit) loads only when Customize is opened.
const DashboardEditor = dynamic(
  () => loadPart(() => import('../editor/dashboard-editor').then((m) => m.DashboardEditor)),
  { ssr: false, loading: () => <DashboardSkeleton /> }
)

function readChoice(): DashboardRef | null {
  try {
    return parseRef(window.localStorage.getItem(DASHBOARD_CHOICE_KEY))
  } catch {
    return null
  }
}

function writeChoice(ref: DashboardRef) {
  try {
    window.localStorage.setItem(DASHBOARD_CHOICE_KEY, refKey(ref))
  } catch {
    // A per-viewer convenience only.
  }
}

function clearChoice() {
  try {
    window.localStorage.removeItem(DASHBOARD_CHOICE_KEY)
  } catch {
    // A per-viewer convenience only.
  }
}

export function DashboardHome() {
  const { t } = useTranslation()
  const { canAny, can } = usePermissions()
  const permsOrgView = canAny(Permission.DashboardsOrgView, Permission.DashboardsOrgManage)
  const canOrgManage = can(Permission.DashboardsOrgManage)
  const { mutate } = useSWRConfig()
  const revalidate = useRevalidateAllDashboards()
  const belowSm = useIsBelowSm()

  // One request opens the page: both lists and the landing dashboard's
  // figures arrive together (the server applies the landing rule to the
  // remembered choice) and seed the cache keys below, so none of the reads
  // after it fetches. It does not wait for the bootstrap: the server says
  // whether the viewer can read organization dashboards. When it fails, the
  // reads below fetch on their own.
  const [chosen, setChosen] = useState<DashboardRef | null>(readChoice)
  const [arrivalChoice] = useState(() => (chosen ? refKey(chosen) : null))
  const home = useDashboardHome(arrivalChoice)
  const homeSettled = home.status !== 'loading'
  const canOrgView = home.status === 'ready' ? home.hasOrg : permsOrgView
  const homeSeeded = home.status === 'ready' ? { revalidateIfStale: false } : undefined

  const mine = useMyDashboards({ enabled: homeSettled, ...homeSeeded })
  const org = useOrgDashboards(canOrgView && homeSettled, homeSeeded)
  const personal = useMemo(() => mine.data?.data ?? [], [mine.data])
  const organization = useMemo(
    () => (canOrgView ? (org.data?.data ?? []) : undefined),
    [canOrgView, org.data]
  )
  // A list that could not be read is not an empty list.
  const listsError =
    (mine.data ? undefined : mine.error) ?? (canOrgView && !org.data ? org.error : undefined)
  const listsLoading = !homeSettled || mine.isLoading || (canOrgView && org.isLoading)

  // The dashboard being customized, as it was when the editor opened. The
  // lists are read again meanwhile (another tab may change or delete it); the
  // editor stays until the person leaves it.
  const [editing, setEditing] = useState<{ ref: DashboardRef; dashboard: Dashboard } | null>(null)
  const customizing = editing !== null
  const [pendingDelete, setPendingDelete] = useState<Dashboard | null>(null)
  const [pendingOrgDefault, setPendingOrgDefault] = useState<Dashboard | null>(null)

  // A person with no dashboard at all (none of their own, none from the
  // organization) gets a personal copy of the default template, computed in
  // their own scope. Created once. When the copy is refused, another tab of
  // the same person may have made it a moment earlier (names are unique per
  // person, so the server answers the second copy with a conflict): the list
  // is read once more and the page lands on what is there. Only an empty list
  // after that leaves the empty state.
  const seeding = useRef(false)
  const [seededName, setSeeded] = useState<string | null>(null)
  const [seedFailed, setSeedFailed] = useState(false)
  // A failed list read is not "nothing": the organization may have
  // dashboards for the viewer, so no copy is made.
  const nothing =
    !listsLoading &&
    !mine.error &&
    !(canOrgView && org.error) &&
    personal.length === 0 &&
    (organization ?? []).length === 0
  useEffect(() => {
    if (!nothing || seeding.current) return
    seeding.current = true
    const tpl = templateByKey(DEFAULT_TEMPLATE)
    const name = t(templateNameKey(tpl.key), tpl.key)
    createDashboard({
      name,
      description: t(templateDescriptionKey(tpl.key), ''),
      columns: tpl.columns,
      layout: templateLayout(tpl, t),
    })
      .then(async (d) => {
        setSeeded(name)
        // The new dashboard is the whole list: no second request for it.
        await mutate(DASHBOARDS_KEY, { data: [d] }, { revalidate: false })
        setChosen({ kind: 'personal', id: d.id })
        writeChoice({ kind: 'personal', id: d.id })
      })
      .catch(async () => {
        const list = await fetchMyDashboards().catch(() => null)
        if (list && list.data.length > 0) {
          await mutate(DASHBOARDS_KEY, list, { revalidate: false })
          return
        }
        setSeedFailed(true)
      })
  }, [nothing, mutate, t])

  const landing = useMemo(
    () => (listsLoading ? null : pickLanding(personal, organization ?? [], chosen)),
    [listsLoading, personal, organization, chosen]
  )
  const active = editing?.ref ?? landing
  const dashboard =
    (active &&
      (active.kind === 'personal' ? personal : (organization ?? [])).find(
        (d) => d.id === active.id
      )) ??
    editing?.dashboard
  const customize = () => {
    if (active && dashboard) setEditing({ ref: active, dashboard })
  }

  // `/?customize=1` (from the dashboards list) opens straight in customize mode.
  const startCustomizing = useSearchParams()?.get('customize') === '1'
  const customizeStarted = useRef(false)
  useEffect(() => {
    if (!startCustomizing || customizeStarted.current || !dashboard || !active) return
    customizeStarted.current = true
    if (active.kind === 'personal' || canOrgManage) setEditing({ ref: active, dashboard })
  }, [startCustomizing, dashboard, active, canOrgManage])

  // The home response already carried the landing dashboard's figures: that
  // one key is not read again on arrival (later reads and polling are normal).
  const activeDataKey = active ? dashboardDataKey(active.kind, active.id) : null
  const data = useDashboardData(active?.kind ?? 'personal', active?.id ?? null, {
    revalidateIfStale: !(home.status === 'ready' && home.dataKey === activeDataKey),
  })
  // The figures are being counted for the first time: one notice.
  const firstBuild = isFirstBuild(data.data)

  const choose = useCallback((ref: DashboardRef) => {
    setChosen(ref)
    setEditing(null)
    writeChoice(ref)
  }, [])

  // Ways out of the editor that are not links (those are held by the editor's
  // LeaveGuard): unsaved changes ask first.
  const [unsaved, setUnsaved] = useState(false)
  const [afterAsking, setAfterAsking] = useState<{ go: () => void } | null>(null)
  const { requestClose, prompt: discardPrompt } = useDiscardPrompt(
    () => true,
    () => afterAsking?.go()
  )
  const leaveEditor = (go: () => void) => {
    if (!customizing || !unsaved) return go()
    setAfterAsking({ go })
    requestClose()
  }

  // The exposure flow panel is added once, at the top, to a dashboard that
  // existed before it (flow_panel_at is null) and that this person may edit.
  // The server makes the add idempotent; the ref keeps this page to one call
  // per dashboard, never one per render. A viewer without edit rights triggers
  // nothing.
  const isOrg = active?.kind === 'organization'
  const canCustomize = !!dashboard && (isOrg ? canOrgManage : true)
  const flowTried = useRef(new Set<string>())
  const [flowAdded, setFlowAdded] = useState(false)
  const flowEligible = !!dashboard && canCustomize && flowPanelEligible(dashboard)
  const flowKind = active?.kind
  const flowId = dashboard?.id
  useEffect(() => {
    if (!flowEligible || !flowKind || !flowId || flowTried.current.has(flowId)) return
    flowTried.current.add(flowId)
    const kind = flowKind
    const id = flowId
    addFlowPanel(id, kind)
      .then(async (res) => {
        await Promise.all([revalidate(), mutate(dashboardDataKey(kind, id))])
        if (!res.added || !res.widget_id) return
        setFlowAdded(true)
        const widgetId = res.widget_id
        toast.success(t('dashboards.flowPanel.added', 'Exposure flow added at the top'), {
          action: {
            label: t('dashboards.flowPanel.undo', 'Undo'),
            onClick: () => {
              undoFlowPanel(id, kind, widgetId)
                .then(() => Promise.all([revalidate(), mutate(dashboardDataKey(kind, id))]))
                .catch((e) => toast.error(getErrorMessage(e)))
            },
          },
        })
      })
      .catch(() => {
        // Offered again on the next open; nothing to tell the viewer.
      })
  }, [flowEligible, flowKind, flowId, revalidate, mutate, t])

  // The offer on a personal copy of a template that has gained widgets since
  // the copy was made. Nothing changes until the viewer chooses. It waits for
  // the next open while the flow panel is being added or was just added.
  const [hintDismissed, setHintDismissed] = useState(true)
  useEffect(() => setHintDismissed(readLayoutHintDismissed()), [])
  const [hintBusy, setHintBusy] = useState(false)
  const layoutHint =
    !hintDismissed && !seededName && !flowAdded && !flowEligible && active?.kind === 'personal'
      ? layoutHintFor(dashboard ? { ...dashboard, kind: 'personal' } : undefined)
      : null
  const dismissHint = () => {
    writeLayoutHintDismissed()
    setHintDismissed(true)
  }
  const addTemplateWidgets = async () => {
    if (!dashboard || !layoutHint) return
    setHintBusy(true)
    try {
      await updateDashboard(dashboard.id, {
        name: dashboard.name,
        description: dashboard.description,
        columns: dashboard.columns,
        layout: withTemplateWidgets(
          dashboard.layout ?? [],
          templateByKey(layoutHint.template),
          layoutHint.missing,
          t
        ),
        expected_revision: dashboard.revision,
      })
      dismissHint()
      await Promise.all([revalidate(), data.mutate()])
      toast.success(
        t('dashboards.layoutHint.added', 'The new widgets were added to this dashboard')
      )
    } catch (e) {
      // Changed elsewhere: nothing was stored. Show the newer version, with
      // the offer again if it still applies.
      if (saveConflictOf(e) === 'changed') {
        await Promise.all([revalidate(), data.mutate()])
        toast.info(t('dashboards.conflict.title', 'This dashboard has a newer version'))
      } else toast.error(getErrorMessage(e))
    } finally {
      setHintBusy(false)
    }
  }
  const switchToTemplate = async () => {
    if (!layoutHint) return
    setHintBusy(true)
    try {
      const tpl = templateByKey(layoutHint.template)
      const name = t(templateNameKey(tpl.key), tpl.key)
      // Names are unique per person: the copy the hint is shown on often has
      // the template's own name.
      const base = t('dashboards.layoutHint.copyName', '{name} (new layout)', { name })
      const copyName = uniqueDashboardName(
        name,
        personal.map((d) => d.name),
        base
      )
      const d = await createDashboard({
        name: copyName,
        description: t(templateDescriptionKey(tpl.key), ''),
        columns: tpl.columns,
        layout: templateLayout(tpl, t),
      })
      dismissHint()
      await revalidate()
      choose({ kind: 'personal', id: d.id })
      toast.success(
        t(
          'dashboards.layoutHint.switched',
          'The new {name} layout was added; your dashboard is kept',
          {
            name,
          }
        )
      )
    } catch (e) {
      toast.error(getErrorMessage(e))
    } finally {
      setHintBusy(false)
    }
  }
  const hintNames = layoutHint
    ? layoutHint.missing.slice(0, 4).map((m) => t(metricNameKey(m), m))
    : []
  const hintMore = layoutHint ? layoutHint.missing.length - hintNames.length : 0

  const refresh = async () => {
    if (!active) return
    const fresh = await refreshDashboard(active.kind, active.id)
    await mutate(dashboardDataKey(active.kind, active.id), fresh, { revalidate: false })
  }

  const schedule = async (s: DashboardRefreshSchedule) => {
    if (!active) return
    await setDashboardSchedule(active.kind, active.id, s)
    await Promise.all([revalidate(), data.mutate()])
  }

  // The new default shows in the switcher and menu: no success toast.
  const setDefault = async (d: Dashboard, org: boolean) => {
    try {
      await (org ? setOrgDefaultDashboard(d.id) : setDefaultDashboard(d.id))
      // A stored last choice outranks the default on the next visit, so the
      // new personal default would never take effect.
      if (!org) {
        clearChoice()
        setChosen(null)
      }
      await revalidate()
    } catch (e) {
      toast.error(getErrorMessage(e))
    }
  }

  const duplicate = async (id: string) => {
    try {
      const copy = await duplicateOrgDashboard(id)
      await revalidate()
      choose({ kind: 'personal', id: copy.id })
      toast.success(t('dashboards.actions.duplicated', 'A copy was added to your dashboards'))
    } catch (e) {
      toast.error(getErrorMessage(e))
    }
  }

  const remove = async (d: Dashboard) => {
    try {
      await deleteDashboard(d.id)
      setEditing(null)
      await revalidate()
      setPendingDelete(null)
      setChosen(null)
      toast.success(t('confirm.dashboard.deleted', 'Dashboard "{name}" deleted', { name: d.name }))
    } catch (e) {
      toast.error(getErrorMessage(e))
    }
  }

  const canSchedule = !!dashboard && (isOrg ? canOrgManage : true)
  const isDefault = dashboard ? (isOrg ? dashboard.is_org_default : dashboard.is_default) : false

  // Customize is a toolbar button from 640px and an item of this menu below
  // it; the refresh schedule is an item of this menu at every width.
  const menuItems: ActionMenuEntry[] = []
  if (dashboard) {
    if (canCustomize && belowSm)
      menuItems.push({
        id: 'customize',
        label: t('dashboards.actions.customize', 'Customize'),
        icon: SlidersHorizontal,
        disabledReason: customizing
          ? t('dashboards.actions.customizing', 'Already customizing')
          : undefined,
        onSelect: () => customize(),
      })
    if (isOrg)
      menuItems.push({
        id: 'duplicate',
        label: t('dashboards.actions.duplicate', 'Duplicate to mine'),
        icon: Copy,
        onSelect: () => leaveEditor(() => void duplicate(dashboard.id)),
      })
    if (!isDefault && (!isOrg || canOrgManage))
      menuItems.push({
        id: 'default',
        label: isOrg
          ? t('dashboards.actions.setOrgDefault', 'Set as organization default')
          : t('dashboards.actions.setDefault', 'Set as my default'),
        icon: Star,
        onSelect: () =>
          isOrg ? setPendingOrgDefault(dashboard) : void setDefault(dashboard, false),
      })
    if (!isOrg || canOrgManage)
      menuItems.push({
        id: 'edit',
        label: t('dashboards.actions.edit', 'Edit details'),
        icon: Pencil,
        href: `/dashboards?edit=${encodeURIComponent(dashboard.id)}${isOrg ? '&kind=organization' : ''}`,
      })
    if (canSchedule && !customizing)
      menuItems.push({
        ...scheduleSubmenu(t, dashboard.refresh_schedule, schedule),
        section: 'schedule',
      })
    if (!isOrg)
      menuItems.push({
        id: 'delete',
        label: t('dashboards.actions.delete', 'Delete'),
        icon: Trash2,
        destructive: true,
        onSelect: () => setPendingDelete(dashboard),
      })
  }

  return (
    <Main>
      <PageStack>
        {/* The dashboard's name is the switcher (a chevron right after it).
            The actions sit at the end of the title row at every width:
            Customize (from 640px; in More below it), Refresh now and More,
            which also holds the refresh schedule. */}
        <PageHeader
          title={dashboard?.name ?? t('dashboards.title', 'Dashboard')}
          titleAction={
            listsLoading ? (
              <DashboardSwitcherPending />
            ) : (
              <DashboardSwitcher
                personal={personal}
                organization={organization}
                active={active}
                onChoose={(ref) => leaveEditor(() => choose(ref))}
              />
            )
          }
          // Whose figures these are and how fresh: one line under the name,
          // part of the header, so the widgets start right below it. While
          // the lists load, a line of the same height holds its place. A
          // building or stale notice is under the header, never inside it,
          // so the title row's controls never move.
          description={
            dashboard && active ? (
              <DashboardFreshness kind={active.kind} data={data.data} />
            ) : listsLoading ? (
              <Skeleton className="h-4 w-56 max-w-full" data-testid="dashboard-meta-pending" />
            ) : undefined
          }
        >
          {dashboard && (
            <div
              className="flex min-w-0 flex-nowrap items-center gap-2"
              data-testid="dashboard-toolbar"
            >
              {canCustomize && (
                <Button
                  variant="outline"
                  size="sm"
                  className="hidden sm:inline-flex"
                  onClick={() => customize()}
                  disabled={customizing}
                >
                  <SlidersHorizontal className="h-4 w-4" aria-hidden />
                  {t('dashboards.actions.customize', 'Customize')}
                </Button>
              )}
              {!customizing && <RefreshButton onRefresh={refresh} iconOnly />}
              <ActionMenu
                title={dashboard.name}
                label={t('dashboards.actions.more', 'More dashboard actions')}
                items={menuItems}
                trigger={
                  <Button
                    variant="outline"
                    size="icon-sm"
                    className="shrink-0"
                    aria-label={t('dashboards.actions.more', 'More dashboard actions')}
                  >
                    <MoreHorizontal className="h-4 w-4" aria-hidden />
                  </Button>
                }
              />
            </div>
          )}
        </PageHeader>

        {listsLoading ? (
          <DashboardSkeleton />
        ) : !dashboard || !active ? (
          listsError ? (
            <ErrorState
              title={t('dashboards.view.errorTitle', 'your dashboards')}
              error={listsError}
              onRetry={() => void revalidate()}
            />
          ) : seedFailed || !nothing ? (
            <EmptyState
              icon={LayoutGrid}
              title={t('dashboards.view.none', 'You have no dashboards yet.')}
              action={
                <Button asChild>
                  <Link href="/dashboards">
                    <Plus aria-hidden />
                    {t('dashboards.switcher.new', 'New dashboard')}
                  </Link>
                </Button>
              }
            />
          ) : (
            <DashboardSkeleton />
          )
        ) : customizing ? (
          <DashboardEditor
            key={refKey(active)}
            dashboard={dashboard}
            kind={active.kind}
            data={data.data}
            onDirtyChange={setUnsaved}
            onExit={(saved, copy) => {
              setEditing(null)
              if (copy) void revalidate().then(() => choose({ kind: 'personal', id: copy.id }))
              else if (saved) void Promise.all([revalidate(), data.mutate()])
            }}
          />
        ) : (
          <>
            {/* A building or stale notice is a line of its own only when no
                other note shows here; otherwise it opens that note's line,
                so the widgets never sit under two rows of notes. */}
            {!seededName && !layoutHint && !firstBuild && <DashboardDataNotice data={data.data} />}
            {seededName && (
              <p
                className="rounded-md border bg-muted/40 px-3 py-2 text-sm text-muted-foreground"
                role="status"
              >
                {hasDataNotice(data.data) && !firstBuild && (
                  <>
                    <DashboardDataNotice data={data.data} inline />{' '}
                  </>
                )}
                {t(
                  'dashboards.view.seeded',
                  'This is the {name} layout, shown for what you can access.',
                  { name: seededName }
                )}{' '}
                <button
                  type="button"
                  className="font-medium text-foreground underline"
                  onClick={() => customize()}
                >
                  {t('dashboards.actions.customize', 'Customize')}
                </button>{' '}
                <Link href="/dashboards" className="font-medium text-foreground underline">
                  {t('dashboards.view.chooseAnother', 'Choose another')}
                </Link>
              </p>
            )}
            {layoutHint && (
              <div
                className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-sm"
                role="status"
                data-testid="layout-hint"
              >
                <span className="min-w-0 flex-1 basis-60 text-muted-foreground">
                  {hasDataNotice(data.data) && !firstBuild && (
                    <>
                      <DashboardDataNotice data={data.data} inline />{' '}
                    </>
                  )}
                  {layoutHint.missing.length > 0
                    ? t('dashboards.layoutHint.text', 'New on the {template} layout: {names}.', {
                        template: t(templateNameKey(layoutHint.template), layoutHint.template),
                        names:
                          hintNames.join(', ') +
                          (hintMore > 0
                            ? ` ${t('dashboards.layoutHint.more', 'and {n} more', { n: hintMore })}`
                            : ''),
                      })
                    : t(
                        'dashboards.layoutHint.rearranged',
                        'The {template} layout has a new arrangement: the most important figures first.',
                        {
                          template: t(templateNameKey(layoutHint.template), layoutHint.template),
                        }
                      )}
                </span>
                {layoutHint.missing.length > 0 && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={hintBusy}
                    onClick={addTemplateWidgets}
                  >
                    {t('dashboards.layoutHint.add', 'Add them to this dashboard')}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant={layoutHint.missing.length > 0 ? 'ghost' : 'outline'}
                  disabled={hintBusy}
                  onClick={switchToTemplate}
                >
                  {t('dashboards.layoutHint.switch', 'Switch to the new layout')}
                </Button>
                <Button
                  size="icon"
                  variant="ghost"

                  onClick={dismissHint}
                  aria-label={t('dashboards.layoutHint.dismiss', 'Dismiss')}
                >
                  <X className="h-4 w-4" aria-hidden />
                </Button>
              </div>
            )}
            {!customizing && <CurrentOpenFindings />}
            {/* The first count of the figures: one notice, not a box per
                widget that each says "No data yet". */}
            {firstBuild ? (
              <DashboardFirstBuild />
            ) : (
              <DashboardView
                dashboard={dashboard}
                data={data.data}
                loading={data.isLoading}
                failed={!!data.error && !data.data}
                onRetry={() => data.mutate()}
                onCustomize={canCustomize ? () => customize() : undefined}
              />
            )}
            <OutOfScopeLine
              open={data.data?.out_of_scope?.open}
              critical={data.data?.out_of_scope?.critical}
            />
          </>
        )}
      </PageStack>
      {discardPrompt}
      <ConfirmDialog
        open={pendingOrgDefault !== null}
        onOpenChange={(open) => !open && setPendingOrgDefault(null)}
        title={t('confirm.dashboard.orgDefaultTitle', 'Make "{name}" the organization default?', {
          name: pendingOrgDefault?.name ?? '',
        })}
        desc={t(
          'confirm.dashboard.orgDefaultDesc',
          'It becomes the dashboard people see first when they have not set a default of their own. You can pick another default at any time.'
        )}
        confirmText={t('confirm.dashboard.orgDefaultButton', 'Set as organization default')}
        handleConfirm={async () => {
          const target = pendingOrgDefault
          setPendingOrgDefault(null)
          if (target) await setDefault(target, true)
        }}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(open) => !open && setPendingDelete(null)}
        destructive
        title={t('confirm.dashboard.deleteTitle', 'Delete dashboard "{name}"?', {
          name: pendingDelete?.name ?? '',
        })}
        desc={t(
          'confirm.dashboard.deleteDescPersonal',
          'Your dashboard and its layout are deleted. Copies you shared and the data behind the widgets are not affected.'
        )}
        confirmText={t('confirm.dashboard.deleteButton', 'Delete dashboard')}
        handleConfirm={() => (pendingDelete ? remove(pendingDelete) : undefined)}
      />
    </Main>
  )
}
