'use client'

/**
 * The CI/CD page's Connections tab (api RFC-051): whether CI works first
 * (one status line), then one line per trust configuration. A line opens the
 * configuration in a sheet: Health (refused jobs with one-click fixes), Rules
 * (the editor, rare rules folded), Scope (its repository scope entries) and
 * the pipeline snippet. The organization-wide "Require OIDC" switch is folded
 * at the end. The one way to add a configuration is the page's "Connect a CI
 * provider". Writes need scans:ci:write; the API is the authority.
 */

import { useCallback, useMemo, useState } from 'react'
import { toast } from 'sonner'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  KeyRound,
  Trash2,
} from 'lucide-react'
import {
  DetailHeader,
  DetailSheet,
  DetailTabs,
  EmptyState,
  ErrorState,
  RelativeTime,
} from '@/features/shared'
import { ProviderIcon } from '@/features/scm-connections'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { confirmName } from '@/lib/confirm-name'
import { useTranslation } from '@/context/i18n-provider'
import { formatLocalized } from '@/lib/format-date'
import { getErrorMessage } from '@/lib/api/error-handler'
import { Permission, usePermissions } from '@/lib/permissions'
import { useUrlFilter } from '@/hooks/use-url-param'
import { cn } from '@/lib/utils'
import {
  useCISettings,
  useDeleteTrustConfig,
  useTrustConfigs,
  useTrustRefusals,
  useUnverifiedRefusals,
} from '../api/use-ci'
import { PROVIDER_LABEL, joinList } from '../lib/ci'
import {
  configNames,
  isNewRepositoryFix,
  refusalsOf,
  type FixRules,
  type RefusalFix,
} from '../lib/connect'
import { refusedSince, signedRefusals, type SignedRefusals } from '../lib/unverified-refusals'
import { useRefusedSince } from '../lib/use-refused-since'
import type { CITokenRefusal, CITrustConfig, CIUnverifiedRefusal } from '../types'
import { CIRequireOIDC } from './ci-require-oidc'
import { CINewRepositories } from './ci-new-repositories'
import { CITrustScopeEntries, manageScopeSupported } from './ci-trust-scope'
import { CITrustSigningKeysSummary } from './ci-trust-signing-keys'
import {
  CITrustRefusals,
  REFUSAL_NOTICE_DAYS,
  RefusalGroupList,
  recentRefusals,
} from './ci-refusals'
import { groupRefusals, splitRefusals } from '../lib/refusal-groups'
import { SnippetPanel, TrustConfigForm } from './ci-trust-form'
import { CIUnverifiedRefusals, UnverifiedList } from './ci-unverified-refusals'

type TFn = ReturnType<typeof useTranslation>['t']

/** The tabs of a configuration's sheet. */
export const TRUST_SHEET_TABS = ['health', 'rules', 'newRepos', 'scope', 'snippet'] as const
export type TrustSheetTab = (typeof TRUST_SHEET_TABS)[number]

/** The rules of a configuration in one line. */
export function rulesSummary(c: CITrustConfig, t: TFn): string {
  const r = c.rules ?? {}
  const parts: string[] = []
  const add = (key: string, fallback: string, list?: string[]) => {
    if (list?.length) parts.push(t(key, fallback, { list: joinList(list) }))
  }
  add('scans.ci.trust.sumOwners', 'owners {list}', r.owners)
  add('scans.ci.trust.sumRepositories', 'repositories {list}', r.repositories)
  add('scans.ci.trust.sumRefs', 'refs {list}', r.refs)
  add('scans.ci.trust.sumEnvironments', 'environments {list}', r.environments)
  add('scans.ci.trust.sumEvents', 'events {list}', r.events)
  add('scans.ci.trust.sumWorkflowRefs', 'pipeline definitions {list}', r.workflow_refs)
  if (r.require_protected_ref)
    parts.push(t('scans.ci.trust.sumProtected', 'protected branches only'))
  return parts.join(', ')
}

/** A configuration works when it is on and has let a job in. */
export function isWorking(c: CITrustConfig): boolean {
  return c.enabled !== false && !!c.last_used_at
}

/** The newest accepted job over every configuration ('' for none). */
export function lastAccepted(configs: CITrustConfig[]): string {
  return configs.reduce(
    (best, c) =>
      c.last_used_at && (!best || Date.parse(c.last_used_at) > Date.parse(best))
        ? c.last_used_at
        : best,
    ''
  )
}

export function CIConnections() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const canWrite = can(Permission.CIWrite)
  const { data, error, isLoading, mutate } = useTrustConfigs()
  const configs = useMemo(() => data?.data ?? [], [data])
  const refusals = useTrustRefusals({ enabled: canWrite })
  const refusedList = useMemo(() => refusals.data?.data ?? [], [refusals.data])
  // The clock is read once per mount; a render must not change the answer.
  const [now] = useState(() => Date.now())
  const recent = useMemo(() => recentRefusals(refusedList, now), [refusedList, now])
  const unverified = useUnverifiedRefusals({ enabled: canWrite })
  const unverifiedList = useMemo(
    () => (canWrite ? (unverified.data?.data ?? []) : []),
    [canWrite, unverified.data]
  )
  const signed = useMemo(
    () => signedRefusals(unverifiedList, configs, now),
    [unverifiedList, configs, now]
  )
  // A list that did not load is not an empty one.
  const unchecked = canWrite && (!!refusals.error || !!unverified.error)
  const checkAgain = () => {
    void refusals.mutate()
    void unverified.mutate()
  }
  // The open sheet lives in the URL, so a notification or a link can open it.
  const [openId, setOpenId] = useUrlFilter('connection', '')
  const [refusedParam, setRefusedParam] = useUrlFilter('refused', '')
  const open = configs.find((c) => c.id === openId) ?? null
  // Its tab too: a scope row leads to where a repository is blocked.
  const [tabParam, setTabParam] = useUrlFilter('connection_tab', '')
  const sheetTab = TRUST_SHEET_TABS.find((x) => x === tabParam) ?? 'health'
  const setSheetTab = (v: TrustSheetTab) => setTabParam(v === 'health' ? '' : v)
  const [fix, setFix] = useState<RefusalFix | null>(null)

  const openConfig = (c: CITrustConfig, tab: TrustSheetTab = 'health', f?: RefusalFix) => {
    setRefusedParam('')
    setFix(f ?? null)
    setSheetTab(tab)
    setOpenId(c.id ?? '')
  }
  /** The configuration a refusal's fix edits: the one naming its project, else the only one of its provider. */
  const targetOf = (r: CITokenRefusal): CITrustConfig | undefined => {
    const named = configs.find((c) => configNames(c, r.repository ?? '', r.provider))
    if (named) return named
    const same = configs.filter((c) => c.provider === r.provider)
    return same.length === 1 ? same[0] : undefined
  }

  return (
    <div className="space-y-4" data-testid="ci-connections">
      {error ? (
        <ErrorState
          title={t('scans.ci.trust.configs', 'CI trust configurations')}
          error={error}
          onRetry={() => mutate()}
        />
      ) : isLoading ? (
        <Skeleton className="h-24 w-full" />
      ) : configs.length === 0 ? (
        <EmptyState
          icon={KeyRound}
          title={t('scans.ci.connections.emptyTitle', 'No CI provider connected yet')}
          description={
            canWrite
              ? t(
                  'scans.ci.connections.empty',
                  'Connect a CI provider to let its jobs send results with their own identity. No secret goes into CI.'
                )
              : t('scans.ci.setup.askAdmin', 'Ask an administrator to connect a pipeline.')
          }
        />
      ) : (
        <>
          <ConnectionsStatus
            configs={configs}
            refused={canWrite ? recent.length : 0}
            signed={signed}
            unchecked={unchecked}
            onCheckAgain={checkAgain}
            onSeeWhy={() => setRefusedParam('1')}
          />
          <ul className="divide-y rounded-lg border" data-testid="ci-trust-list">
            {configs.map((c) => (
              <ConnectionRow
                key={c.id}
                config={c}
                signed={signedRefusals(unverifiedList, [c], now)}
                refused={
                  canWrite
                    ? recentRefusals(refusalsOf(c, refusedList), now, undefined, c.rules).length
                    : 0
                }
                onOpen={() => openConfig(c)}
              />
            ))}
          </ul>
        </>
      )}
      <CIUnverifiedRefusals canWrite={canWrite} configs={configs} />
      <OrganizationRules canWrite={canWrite} />
      {open && (
        <TrustSheet
          key={open.id}
          config={open}
          canWrite={canWrite}
          refusals={refusalsOf(open, refusedList)}
          otherConnections={configs.some(
            (c) => c.id !== open.id && c.provider === open.provider && c.enabled !== false
          )}
          signed={signedRefusals(unverifiedList, [open], now)}
          unchecked={unchecked}
          tab={sheetTab}
          onTab={(v) => {
            if (v !== 'rules') setFix(null)
            setSheetTab(v)
          }}
          fix={fix}
          onFix={(f) => {
            setFix(f)
            setSheetTab(isNewRepositoryFix(f) ? 'newRepos' : 'rules')
          }}
          onClose={() => {
            setFix(null)
            setSheetTab('health')
            setOpenId('')
          }}
          onChanged={() => void mutate()}
        />
      )}
      {canWrite && (
        <RefusedSheet
          signed={signed.now}
          configs={configs}
          ruleRefusals={refusedList.length > 0}
          open={!!refusedParam}
          onClose={() => setRefusedParam('')}
          onFix={(r, f) => {
            const c = targetOf(r)
            if (c) openConfig(c, isNewRepositoryFix(f) ? 'newRepos' : 'rules', f)
          }}
          canFix={(r) => !!targetOf(r)}
          rulesOf={(r) => targetOf(r)?.rules}
        />
      )}
    </div>
  )
}

/** One line: is CI working, when did a job last get in, and how many were refused. */
function ConnectionsStatus({
  configs,
  refused,
  signed,
  unchecked,
  onCheckAgain,
  onSeeWhy,
}: {
  configs: CITrustConfig[]
  refused: number
  signed: SignedRefusals
  /** The refusals did not load: none shown does not mean none. */
  unchecked: boolean
  onCheckAgain: () => void
  onSeeWhy: () => void
}) {
  const { t } = useTranslation()
  const working = configs.filter(isWorking).length
  const last = lastAccepted(configs)
  const sinceText = useRefusedSince()
  const refusedNow = sinceText(signed.now)
  const before = refusedSince(signed.before).count
  const ok = working > 0 && refused === 0 && !refusedNow && !unchecked
  const seeWhy =
    'rounded-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
  // One sentence that wraps like text on a phone: the icon, then the parts.
  const sentence = (
    <p className="text-sm" data-testid="ci-connections-status">
      <StatusIcon ok={ok} />
      <span className="font-medium">
        {working === 0
          ? t('scans.ci.status.noneWorking', 'No connection has let a job in yet')
          : t(
              working === 1 ? 'scans.ci.status.working.one' : 'scans.ci.status.working.other',
              working === 1 ? '1 connection working' : '{count} connections working',
              { count: working }
            )}
      </span>
      {last && (
        <span className="text-muted-foreground">
          {t('scans.ci.status.lastJob', ', last accepted job')} <RelativeTime date={last} />
        </span>
      )}
      <span className="text-muted-foreground">.</span>
      {unchecked && (
        <span data-testid="ci-connections-unchecked">
          {' '}
          {t('scans.ci.status.unchecked', 'Refused jobs could not be checked.')}{' '}
          <button type="button" onClick={onCheckAgain} className={seeWhy}>
            {t('common.retry', 'Retry')}
          </button>
        </span>
      )}
      {refusedNow && (
        <>
          {' '}
          <button
            type="button"
            onClick={onSeeWhy}
            data-testid="ci-connections-signed-why"
            className={seeWhy}
          >
            {t('scans.ci.signedRefused.seeWhy', '{refused}: see why', { refused: refusedNow })}
          </button>
        </>
      )}
      {refused > 0 && (
        <>
          {' '}
          <button
            type="button"
            onClick={onSeeWhy}
            data-testid="ci-connections-see-why"
            className={seeWhy}
          >
            {t(
              refused === 1 ? 'scans.ci.status.refused.one' : 'scans.ci.status.refused.other',
              refused === 1 ? '1 job refused: see why' : '{count} jobs refused: see why',
              { count: refused }
            )}
          </button>
        </>
      )}
    </p>
  )
  if (refusedNow || before === 0) return sentence
  return (
    <div className="space-y-0.5">
      {sentence}
      <p className="text-sm text-muted-foreground" data-testid="ci-connections-refused-before">
        <RefusedBefore count={before} />
      </p>
    </div>
  )
}

/** The quiet second line of something that works again. */
function RefusedBefore({ count }: { count: number }) {
  const { t } = useTranslation()
  return t('scans.ci.signedRefused.before', '{count} refused before that', { count })
}

/** The icon of a status sentence, inline so the sentence wraps like text. */
function StatusIcon({ ok }: { ok: boolean }) {
  const Icon = ok ? CheckCircle2 : AlertTriangle
  return (
    <Icon
      className={cn(
        'mr-1.5 inline size-4 -translate-y-px align-middle',
        ok ? 'text-success' : 'text-warning'
      )}
      aria-hidden
    />
  )
}

/** A configuration as one line; the whole line opens its sheet. */
function ConnectionRow({
  config: c,
  refused: ruleRefused,
  signed,
  onOpen,
}: {
  config: CITrustConfig
  refused: number
  signed: SignedRefusals
  onOpen: () => void
}) {
  const { t } = useTranslation()
  const summary = rulesSummary(c, t)
  const refused = ruleRefused + refusedSince(signed.now).count
  const before = refusedSince(signed.before).count
  return (
    <li data-testid="ci-trust-row">
      <button
        type="button"
        onClick={onOpen}
        className="flex w-full flex-col gap-1 p-3 text-left hover:bg-muted/50 focus-visible:bg-muted/50 focus-visible:outline-none sm:flex-row sm:items-center sm:justify-between sm:gap-4"
      >
        <span className="min-w-0 space-y-0.5">
          <span className="flex flex-wrap items-center gap-2">
            {/* Icon and name are one flex row: the icon stays at the start of the name's first line. */}
            <span className="flex min-w-0 items-start gap-2" data-testid="ci-trust-title">
              <span
                className="flex h-6 shrink-0 items-center text-muted-foreground"
                data-testid="ci-trust-icon"
                aria-hidden
              >
                <ProviderIcon provider={c.provider ?? ''} />
              </span>
              <span className="min-w-0 break-words font-medium" data-testid="ci-trust-name">
                {c.name}
              </span>
            </span>
            {c.enabled === false && (
              <Badge variant="secondary">{t('scans.ci.disabled', 'Disabled')}</Badge>
            )}
            {c.rules?.allow_fork_pull_requests && (
              <Badge variant="destructive">
                {t('scans.ci.trust.forkBadge', 'Fork pull requests')}
              </Badge>
            )}
          </span>
          <span
            className="block truncate text-sm text-muted-foreground"
            title={`${PROVIDER_LABEL[c.provider ?? ''] ?? c.provider}${summary ? `, ${summary}` : ''}`}
          >
            {PROVIDER_LABEL[c.provider ?? ''] ?? c.provider}
            {summary ? `, ${summary}` : ''}
          </span>
        </span>
        <span
          className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground"
          data-testid="ci-trust-health"
        >
          <span className="min-w-0">
            {c.last_used_at ? (
              <>
                {t('scans.ci.health.lastAccepted', 'Last accepted job')}{' '}
                <RelativeTime date={c.last_used_at} />
              </>
            ) : (
              t('scans.ci.health.noneAccepted', 'No job accepted yet')
            )}
            {refused === 0 && before > 0 && (
              <span className="block" data-testid="ci-trust-refused-before">
                <RefusedBefore count={before} />
              </span>
            )}
          </span>
          {refused > 0 && (
            <span
              className="shrink-0 whitespace-nowrap font-medium text-warning"
              data-testid="ci-trust-refused"
            >
              {t('scans.ci.health.refusedCount', '{count} refused', { count: refused })}
            </span>
          )}
          <ChevronRight className="ml-auto size-4 shrink-0" aria-hidden />
        </span>
      </button>
    </li>
  )
}

/** Organization-wide CI rules, folded: changed once, rarely again. */
function OrganizationRules({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  const { data } = useCISettings()
  const [open, setOpen] = useState(false)
  const required = !!data?.require_oidc
  return (
    <Collapsible open={open} onOpenChange={setOpen} data-testid="ci-org-rules">
      {/* A plain trigger: its summary wraps on a phone instead of running off the edge. */}
      <CollapsibleTrigger
        className="flex items-start gap-1.5 rounded-sm text-left text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        aria-expanded={open}
      >
        <ChevronDown
          className={cn('mt-0.5 size-4 shrink-0 transition-transform', open && 'rotate-180')}
          aria-hidden
        />
        <span>
          <span className="font-medium">{t('scans.ci.orgRules.title', 'Organization rules')}</span>
          {data && (
            <span className={required ? 'text-muted-foreground' : 'text-warning'}>
              {' '}
              {required
                ? t('scans.ci.orgRules.oidcOn', '(Require OIDC for CI results: on)')
                : t('scans.ci.orgRules.oidcOff', '(Require OIDC for CI results: off)')}
            </span>
          )}
        </span>
      </CollapsibleTrigger>
      <CollapsibleContent className="pt-2">
        <CIRequireOIDC canWrite={canWrite} />
      </CollapsibleContent>
    </Collapsible>
  )
}

/** One configuration in a sheet: health, rules, scope entries and snippet. */
function TrustSheet({
  config,
  canWrite,
  refusals,
  otherConnections,
  signed,
  unchecked,
  tab,
  onTab,
  fix,
  onFix,
  onClose,
  onChanged,
}: {
  config: CITrustConfig
  canWrite: boolean
  refusals: CITokenRefusal[]
  /** Another connection of the same provider is on. */
  otherConnections: boolean
  signed: SignedRefusals
  unchecked: boolean
  tab: TrustSheetTab
  onTab: (tab: TrustSheetTab) => void
  fix: RefusalFix | null
  onFix: (fix: RefusalFix) => void
  onClose: () => void
  onChanged: () => void
}) {
  const { t } = useTranslation()
  const [deleting, setDeleting] = useState(false)
  const { trigger: remove } = useDeleteTrustConfig()
  const tabs: { value: TrustSheetTab; label: string }[] = [
    { value: 'health', label: t('scans.ci.sheet.health', 'Health') },
    { value: 'rules', label: t('scans.ci.sheet.rules', 'Rules') },
    // A connection that accepts every project of its GitLab: projects seen
    // for the first time wait here for approval.
    ...(config.rules?.all_repositories && canWrite
      ? [{ value: 'newRepos' as const, label: t('scans.ci.newRepos.title', 'New repositories') }]
      : []),
    ...(manageScopeSupported(config.provider)
      ? [{ value: 'scope' as const, label: t('scans.ci.sheet.scope', 'Scope') }]
      : []),
    { value: 'snippet', label: t('scans.ci.trust.snippet', 'Pipeline snippet') },
  ]
  // No New repositories tab: what this connection accepts is in its rules.
  const wanted = tab === 'newRepos' && !tabs.some((x) => x.value === tab) ? 'rules' : tab
  const shown = tabs.some((x) => x.value === wanted) ? wanted : 'health'
  return (
    <DetailSheet
      open
      onOpenChange={(o) => !o && onClose()}
      panel={shown}
      header={
        <DetailHeader
          title={config.name ?? ''}
          badges={
            config.enabled === false ? (
              <Badge variant="secondary">{t('scans.ci.disabled', 'Disabled')}</Badge>
            ) : undefined
          }
          meta={[PROVIDER_LABEL[config.provider ?? ''] ?? config.provider ?? '']}
          onClose={onClose}
          menu={
            canWrite
              ? [
                  {
                    label: t('scans.ci.trust.deleteLabel', 'Delete {name}', {
                      name: config.name ?? '',
                    }),
                    icon: Trash2,
                    destructive: true,
                    onSelect: () => setDeleting(true),
                  },
                ]
              : undefined
          }
        />
      }
      tabs={<DetailTabs tabs={tabs} value={shown} onValueChange={onTab} />}
    >
      {shown === 'health' ? (
        <HealthPanel
          config={config}
          refusals={refusals}
          signed={signed}
          unchecked={unchecked}
          onFix={canWrite ? onFix : undefined}
        />
      ) : shown === 'rules' ? (
        canWrite ? (
          <TrustConfigForm
            key={fix ? `${fix.kind}:${'value' in fix ? fix.value : ''}` : 'rules'}
            inline
            config={config}
            prefill={fix ?? undefined}
            onClose={() => onTab('health')}
            onReloaded={onChanged}
            onSaved={() => {
              onChanged()
              onTab('health')
            }}
          />
        ) : (
          <p className="text-sm text-muted-foreground">
            {rulesSummary(config, t) || t('scans.ci.sheet.noRules', 'No rule beyond the provider.')}
          </p>
        )
      ) : shown === 'newRepos' ? (
        <CINewRepositories
          key={fix && isNewRepositoryFix(fix) ? `${fix.kind}:${fix.value}` : 'list'}
          config={config}
          canWrite={canWrite}
          onChanged={onChanged}
          otherConnections={otherConnections}
          ask={
            fix && isNewRepositoryFix(fix)
              ? {
                  decision: 'approve',
                  kind: fix.kind === 'approveGroup' ? 'group' : 'project',
                  name: fix.value,
                }
              : undefined
          }
        />
      ) : shown === 'scope' ? (
        <div className="text-sm">
          <CITrustScopeEntries config={config} onChanged={onChanged} />
        </div>
      ) : (
        <SnippetPanel config={config} />
      )}
      <ConfirmDialog
        open={deleting}
        onOpenChange={(o) => !o && setDeleting(false)}
        title={t('confirm.ciTrust.deleteTitle', 'Delete the CI trust "{name}"?', {
          name: config.name ?? '',
        })}
        desc={t(
          'confirm.ciTrust.deleteDesc',
          'Pipelines it admits can no longer send results. Tokens already issued expire within 15 minutes. The repository scope entries it added are removed. This cannot be undone.'
        )}
        confirmText={t('confirm.ciTrust.deleteBtn')}
        destructive
        typeToConfirm={confirmName(config.name, config.id ?? '')}
        handleConfirm={() => {
          setDeleting(false)
          if (!config.id) return
          remove(config.id)
            .then(() => {
              toast.success(t('scans.ci.trust.deleted', 'CI trust deleted'))
              onClose()
              onChanged()
            })
            .catch((e: unknown) => toast.error(getErrorMessage(e)))
        }}
      />
    </DetailSheet>
  )
}

/**
 * The health of a configuration in plain words, judged on what the current
 * rules still refuse (the server judges every refused job again): kinds of
 * job refused lately, else healthy. The last accepted job is the second fact.
 */
export function healthHeadline(
  config: CITrustConfig,
  refusals: CITokenRefusal[],
  now: number,
  t: TFn,
  signedNow = '',
  unchecked = false
): { ok: boolean; text: string } {
  if (signedNow) return { ok: false, text: signedNow }
  const { refused, allowed, unknown } = splitRefusals(refusals, config.rules)
  const kinds = groupRefusals(recentRefusals(refused, now, undefined, config.rules)).length
  if (kinds > 0)
    return {
      ok: false,
      text: t(
        kinds === 1 ? 'scans.ci.health.kindsRefused.one' : 'scans.ci.health.kindsRefused.other',
        kinds === 1
          ? '1 kind of job refused in the last {days, plural, one {# day} other {# days}}'
          : '{count, plural, one {# kind} other {# kinds}} of job refused in the last {days, plural, one {# day} other {# days}}',
        { count: kinds, days: REFUSAL_NOTICE_DAYS }
      ),
    }
  if (unchecked)
    return {
      ok: false,
      text: t('scans.ci.status.unchecked', 'Refused jobs could not be checked.'),
    }
  if (refused.length > 0 || unknown.length > 0)
    return {
      ok: true,
      text: t(
        'scans.ci.health.noneRecent',
        'No job refused in the last {days, plural, one {# day} other {# days}}',
        {
          days: REFUSAL_NOTICE_DAYS,
        }
      ),
    }
  if (allowed.length > 0)
    return {
      ok: true,
      text: t(
        'scans.ci.health.healthyRulesChanged',
        'Healthy: no job refused since the rules changed'
      ),
    }
  if (config.last_used_at)
    return { ok: true, text: t('scans.ci.health.healthy', 'Healthy: no job refused recently') }
  return { ok: false, text: t('scans.ci.health.noneAccepted', 'No job accepted yet') }
}

/** The health in plain words, the last accepted job, the legacy-audience note, and refused jobs with their fixes. */
function HealthPanel({
  config,
  refusals,
  signed,
  unchecked,
  onFix,
}: {
  config: CITrustConfig
  refusals: CITokenRefusal[]
  signed: SignedRefusals
  unchecked: boolean
  onFix?: (fix: RefusalFix) => void
}) {
  const { t, locale } = useTranslation()
  // The clock is read once per mount; a render must not change the answer.
  const [now] = useState(() => Date.now())
  const sinceText = useRefusedSince()
  const headline = healthHeadline(config, refusals, now, t, sinceText(signed.now), unchecked)
  const before = refusedSince(signed.before).count
  const rules = config.rules
  const rulesOf = useCallback(() => rules, [rules])
  return (
    <div className="space-y-4">
      <div className="space-y-1">
        <p className="text-sm font-medium" data-testid="ci-sheet-health">
          <StatusIcon ok={headline.ok} />
          {headline.text}
        </p>
        {config.last_used_at && (
          <p className="text-sm text-muted-foreground" data-testid="ci-sheet-last-accepted">
            {t('scans.ci.health.lastAccepted', 'Last accepted job')}{' '}
            <RelativeTime date={config.last_used_at} />
          </p>
        )}
        {before > 0 && (
          <p className="text-sm text-muted-foreground" data-testid="ci-sheet-refused-before">
            <RefusedBefore count={before} />
          </p>
        )}
      </div>
      {signed.now.length > 0 && <UnverifiedList refusals={signed.now} configs={[config]} />}
      <CITrustSigningKeysSummary config={config} />
      {config.legacy_audience && config.legacy_audience_until && (
        <p className="break-words text-sm text-warning" data-testid="ci-legacy-audience">
          {t(
            'scans.ci.trust.legacyAudience',
            'Pipelines that existed before may still use the old audience {value} until {until}, until they use the new one once. Update their pipeline to the current snippet.',
            {
              value: config.legacy_audience,
              until: formatLocalized(config.legacy_audience_until, locale),
            }
          )}
        </p>
      )}
      {refusals.length === 0 ? (
        !unchecked &&
        signed.now.length + signed.before.length === 0 && (
          <p className="text-sm text-muted-foreground">
            {t('scans.ci.sheet.noRefusals', 'No job of this connection was refused recently.')}
          </p>
        )
      ) : (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">
            {t('scans.ci.sheet.stillRefused', 'Still refused')}
          </h3>
          <p className="text-sm text-muted-foreground">
            {t(
              'scans.ci.health.descriptionJudged',
              'Each refused job is checked again against the rules as they are now; identical jobs are counted on one row. A fix opens the configuration with the change filled in; nothing changes until you save.'
            )}
          </p>
          <RefusalGroupList
            refusals={refusals}
            onFix={onFix ? (_r, f) => onFix(f) : undefined}
            rulesOf={rulesOf}
            testId="ci-health-refusals"
          />
        </div>
      )}
    </div>
  )
}

/** Every recent refused job (the status line's "see why"), each with its fix. */
function RefusedSheet({
  signed,
  configs,
  ruleRefusals,
  open,
  onClose,
  onFix,
  canFix,
  rulesOf,
}: {
  /** Jobs refused for their token, before any rule was looked at. */
  signed: CIUnverifiedRefusal[]
  configs: CITrustConfig[]
  /** Some job was refused by a rule. */
  ruleRefusals: boolean
  open: boolean
  onClose: () => void
  onFix: (refusal: CITokenRefusal, fix: RefusalFix) => void
  canFix: (refusal: CITokenRefusal) => boolean
  rulesOf: (refusal: CITokenRefusal) => FixRules | undefined
}) {
  const { t } = useTranslation()
  return (
    <DetailSheet
      open={open}
      onOpenChange={(o) => !o && onClose()}
      header={
        <DetailHeader
          title={t('scans.ci.refusals.title', 'Recent refused pipelines')}
          onClose={onClose}
        />
      }
    >
      {open && (
        <div className="space-y-4">
          {signed.length > 0 && <UnverifiedList refusals={signed} configs={configs} />}
          {(ruleRefusals || signed.length === 0) && (
            <CITrustRefusals canWrite bare onFix={onFix} canFix={canFix} rulesOf={rulesOf} />
          )}
        </div>
      )}
    </DetailSheet>
  )
}
