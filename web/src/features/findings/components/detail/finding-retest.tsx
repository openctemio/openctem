'use client'

/**
 * Retests of a finding: how one reads, how to start one, and the history
 * shown in the Proof of fix block's Retest details (finding-proof-of-fix.tsx).
 *
 *   ● Verified fixed, awaiting confirmation, 3 min ago   View evidence
 *     https://h/admin answered 404 and the check did not match
 *   Earlier attempts: one line each, outcome chip, reason, time
 *
 * "Retest now" re-runs the check that produced the finding against the origin
 * of its matched-at URL. A verified fix (the endpoint answered and the check
 * did not match) marks the finding not reproducible, or resolves it when the
 * organization auto-resolves; still vulnerable keeps it (or reopens a resolved
 * one); not reproduced and inconclusive change nothing. Each attempt's
 * request and response are shown under "View evidence". Starting one needs
 * findings:verify (the API is the authority; the block only hides a button
 * the API would refuse).
 */

import { useEffect, useRef, useState } from 'react'
import Link from '@/components/link'
import { useSWRConfig } from 'swr'
import { toast } from 'sonner'
import { Loader2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { SEVERITY_BADGE_SOFT } from '@/lib/severity-colors'
import { getErrorMessage } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import { toDisplayText } from '@/lib/untrusted-text'
import { runHref } from '@/features/scans/lib/run-display'
import { safeHref } from '@/lib/safe-href'
import { usePermissions } from '@/context/permission-provider'
import { useTranslation } from '@/context/i18n-provider'
import {
  useFindingRetests,
  useRequestRetest,
  type FindingRetest,
  type FindingRetestWithCheck,
  type RetestActiveCheck,
  type RetestMode,
  type RetestStrategy,
} from '../../api/use-finding-retests'
import {
  shortDigest,
  useFindingRetestCheck,
  type RetestCheck,
} from '../../api/use-finding-retest-check'
import { useFindingEvidenceItems } from '../../api/use-finding-evidence-items'
import { FindingEvidenceItems } from './finding-evidence-items'

interface RetestMeta {
  label: string
  className: string
}

const SUCCESS_SOFT = 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400' // palette-ok: success accent — the theme has no semantic "success" token

type Translate = ReturnType<typeof useTranslation>['t']

/** Used when a caller passes no `t`: the English fallback with {vars} filled in. */
const englishOnly: Translate = (_key, fallback, vars) =>
  (fallback ?? _key).replace(/\{(\w+)\}/g, (m, name: string) =>
    vars && name in vars ? String(vars[name]) : m
  )

/** Why a retest was inconclusive, in words (ids; translated at render). */
const INCONCLUSIVE_TEXT: Record<string, string> = {
  unreachable: 'target unreachable',
  blocked: 'blocked',
  edge_blocked: 'blocked by edge protection',
  access_denied: 'access denied',
  auth_changed: 'authentication required',
  server_error: 'server error',
  endpoint_mismatch: "the check did not request this finding's endpoint",
  no_endpoint_proof: "no proof the finding's endpoint was requested",
  template_changed: 'template changed',
  seen_after_check: 'seen again after the check',
  network_path: 'another or unknown network path',
  no_result: 'no result',
  error: 'error',
  template_not_found: 'check not installed on the sensor',
  version_not_observed: 'version not detected',
  excluded_by_policy: 'check not allowed by the sensor policy',
  no_verdict: 'the tool gave no verdict',
  not_sent: 'this sensor could not send the check',
}

/**
 * What an inconclusive retest means and what to do next, for the reasons the
 * tool gives (ids; translated at render). The finding is unchanged in each.
 */
const INCONCLUSIVE_HELP: Record<string, { text: string; fix: string }> = {
  seen_after_check: {
    text: 'A scan sighted the finding again after the check ran, so the check does not show the current state.',
    fix: 'The finding stays open. Retest again once the fix is deployed.',
  },
  network_path: {
    text: 'An internal address reached another way may be another machine. Finding nothing there does not mean it is fixed.',
    fix: 'The finding is unchanged. Retest from a sensor that uses the same network path, or verify it by hand.',
  },
  endpoint_mismatch: {
    text: "The check ran but did not request this finding's own endpoint, so it proves nothing about it.",
    fix: 'The finding is unchanged. Add a retest check pinned to the exact URL of the finding.',
  },
  no_endpoint_proof: {
    text: "The check ran, but nothing shows it requested this finding's endpoint, so a missing match proves nothing.",
    fix: 'The finding is unchanged. Add a retest check pinned to the exact URL of the finding.',
  },
  matched_elsewhere: {
    text: "The finding's own endpoint no longer matches, but the check matched at another path of the same target.",
    fix: 'The finding stays open as it is. The reason lists the other paths; consider reporting them as their own finding.',
  },
  error: {
    text: 'The tool could not run this check.',
    fix: 'The finding is unchanged. Verify it by hand, or retest after the sensor is updated.',
  },
  not_sent: {
    text: "This sensor's network protection lets only web checks out, so the target never saw this check.",
    fix: 'The finding is unchanged. Verify it by hand.',
  },
  template_not_found: {
    text: "The sensor's template set does not include this check, so it could not be run.",
    fix: "Update the sensor's templates (or the sensor itself), then retest. If the template was removed or renamed upstream, verify the finding by hand.",
  },
  version_not_observed: {
    text: 'The fingerprint scan did not read the software version on the asset, or read one that cannot be compared. A version that is no longer shown is not proof of a fix.',
    fix: 'The finding is unchanged. Check that the service still answers, or verify the installed version by hand.',
  },
  excluded_by_policy: {
    text: "The check is installed, but the sensor's safety policy never runs checks of its class (destructive, intrusive, brute-force or default-login) for a retest.",
    fix: 'The finding is unchanged. Verify it by hand or in a planned test window.',
  },
  edge_blocked: {
    text: 'A CDN or WAF answered in place of the service, so the check could not see the issue.',
    fix: "Ask the target's owner to allowlist our scanner addresses at the edge (Settings, Scanning, Proxies, Scanner addresses), then retest. The finding is unchanged.",
  },
  access_denied: {
    text: 'The server now refuses the exposed page (401 or 403) with no CDN or WAF in front. One refusal is not proof of a fix.',
    fix: 'A second refusal at least an hour later, with no sighting of the finding in between, marks it fixed. Retest again after an hour, or verify it by hand.',
  },
  no_verdict: {
    text: 'The tool ended without a verdict for this finding (it stopped early or never reached the target).',
    fix: 'Retest again. If it repeats, check the sensor and the run log, and update the sensor.',
  },
}

/**
 * How a retest reads, from its status, outcome and what it did to the
 * finding. A non-match is never shown as "Fixed" on its own (RFC-057): only a
 * confirmed fix (the endpoint answered and the check did not match) is.
 */
export function retestMeta(rt: FindingRetest, t: Translate = englishOnly): RetestMeta {
  if (rt.status === 'pending') {
    return {
      label: t('findings.retestPanel.running', 'Retest running'),
      className: 'bg-muted text-muted-foreground',
    }
  }
  switch (rt.outcome) {
    case 'confirmed_fixed':
      return rt.result_status === 'resolved'
        ? {
            label: t('findings.retestPanel.fixedResolved', 'Fixed: verified and resolved'),
            className: SUCCESS_SOFT,
          }
        : {
            label: t('findings.retestPanel.verifiedFixed', 'Verified fixed, awaiting confirmation'),
            className: SUCCESS_SOFT,
          }
    case 'still_vulnerable':
      return rt.prior_status === 'resolved' && rt.result_status !== 'resolved'
        ? {
            label: t('findings.retestPanel.regression', 'Regression: reopened'),
            className: SEVERITY_BADGE_SOFT.high,
          }
        : {
            label: t('findings.retestPanel.stillVulnerable', 'Still vulnerable'),
            className: SEVERITY_BADGE_SOFT.medium,
          }
    case 'still_exposed_elsewhere':
      return {
        label: t('findings.retestPanel.stillExposedElsewhere', 'Still exposed at another path'),
        className: SEVERITY_BADGE_SOFT.medium,
      }
    case 'not_reproduced':
      return {
        label: t('findings.retestPanel.notReproduced', 'Not reproduced, not confirmed'),
        className: 'bg-muted text-muted-foreground',
      }
    default: {
      const whyEn = INCONCLUSIVE_TEXT[rt.reason_code ?? ''] ?? ''
      const why = whyEn ? t(`findings.retestPanel.inconclusiveWhy.${rt.reason_code}`, whyEn) : ''
      return {
        label: why
          ? t('findings.retestPanel.inconclusiveWhy', 'Inconclusive: {why}', { why })
          : t('findings.retestPanel.inconclusive', 'Inconclusive'),
        className: 'bg-muted text-muted-foreground',
      }
    }
  }
}

/**
 * A retest a pentest tester recorded by hand (kind manual): passed, failed or
 * partially fixed, with the tester's notes.
 */
export function manualRetestMeta(rt: FindingRetest, t: Translate): RetestMeta {
  switch (rt.manual_result) {
    case 'passed':
      return {
        label: t('findings.retest.manual.passed', 'Tester retest: fixed'),
        className: SUCCESS_SOFT,
      }
    case 'failed':
      return {
        label: t('findings.retest.manual.failed', 'Tester retest: still vulnerable'),
        className: SEVERITY_BADGE_SOFT.medium,
      }
    case 'partial':
      return {
        label: t('findings.retest.manual.partial', 'Tester retest: partially fixed'),
        className: SEVERITY_BADGE_SOFT.low,
      }
    case 'pending':
    case 'in_progress':
      return {
        label: t('findings.retest.manual.pending', 'Tester retest pending'),
        className: 'bg-muted text-muted-foreground',
      }
    default:
      return {
        label: t('findings.retest.manual.canceled', 'Tester retest canceled'),
        className: 'bg-muted text-muted-foreground',
      }
  }
}

function metaFor(rt: FindingRetest, t: Translate): RetestMeta {
  return rt.kind === 'manual' ? manualRetestMeta(rt, t) : retestMeta(rt, t)
}

/** What the retest button and its tooltip say, from the server's strategy. */
export function retestButtonText(
  t: Translate,
  strategy: RetestStrategy | undefined,
  checkName: string | undefined,
  fallbackRule: string | undefined
): { label: string; title: string } {
  switch (strategy?.kind) {
    case 'version_recheck':
      return {
        label: t('findings.retestPanel.recheckVersion', 'Re-check version'),
        title: t(
          'findings.retestPanel.recheckVersionTitle',
          'Re-check the detected version: {tool} reads the {product} version on the asset again and it is compared with the affected range of {rule}',
          {
            tool: strategy.tool ?? '',
            product: strategy.product || t('findings.retestPanel.theSoftware', 'software'),
            rule: strategy.rule ?? '',
          }
        ),
      }
    case 'custom_check':
      return {
        label: t('findings.retestPanel.now', 'Retest now'),
        title: t('findings.retestPanel.runCheckTitle', 'Run the retest check {name}', {
          name: checkName ?? strategy.rule ?? '',
        }),
      }
    default:
      return {
        label: t('findings.retestPanel.now', 'Retest now'),
        title: t(
          'findings.retestPanel.runTemplateTitle',
          'Run the check {rule} against the target',
          {
            rule: strategy?.rule || fallbackRule || '',
          }
        ),
      }
  }
}

export interface RetestControl {
  /** The server says a retest would run now (`can_retest`). */
  retestable: boolean
  strategy?: RetestStrategy
  /** Why a retest cannot run (a stable code). */
  reason?: string
  activeCheck?: RetestActiveCheck
  /** The retests, newest first. */
  list: FindingRetest[]
  latest?: FindingRetest
  running: boolean
  /** A request is in flight or a retest is running. */
  busy: boolean
  /** The finding's attached retest check, if any. */
  check: RetestCheck | null
  loading: boolean
  /** Starts a retest (the caller has confirmed it) and says so in a toast. */
  request: (mode: RetestMode | 'default') => Promise<void>
}

/**
 * The finding's retests and how to start one. The server says how the
 * finding is re-checked (strategy), whether a retest would run now
 * (can_retest) and why not (reason), from what raised the finding and what
 * the organization's sensors can run. A retest check someone attached makes
 * any finding re-checkable, also one with no tool rule (manual, pentest, bug
 * bounty). When a running retest settles the finding may have moved, so the
 * finding and its activity trail are refreshed.
 */
export function useRetestControl(findingId: string): RetestControl {
  const { t } = useTranslation()
  const { mutate } = useSWRConfig()
  const { data: checkData, isLoading: checkLoading } = useFindingRetestCheck(findingId)
  const check = checkData?.check ?? null
  const { data, isLoading: retestsLoading } = useFindingRetests(findingId)
  const { trigger, isMutating } = useRequestRetest(findingId)
  const list = data?.data ?? []
  const latest = list[0]
  const running = latest?.status === 'pending'
  const strategy = data?.strategy
  const activeCheck = data?.active_check

  const runningId = useRef<string | undefined>(undefined)
  useEffect(() => {
    if (running) {
      runningId.current = latest?.id
      return
    }
    if (runningId.current && latest?.id === runningId.current) {
      runningId.current = undefined
      void mutate(`/api/v1/findings/${findingId}`)
      void mutate(
        (key) =>
          typeof key === 'string' && key.startsWith(`/api/v1/findings/${findingId}/activities`)
      )
    }
  }, [running, latest?.id, findingId, mutate])

  const request = async (mode: RetestMode | 'default') => {
    try {
      await trigger(mode === 'default' ? undefined : mode)
      let description: string
      if (mode === 'active_check') {
        description = t(
          'findings.retestPanel.startedDescActive',
          'The installed check {template} is running against the target.',
          { template: activeCheck?.template ?? '' }
        )
      } else if (strategy?.kind === 'version_recheck') {
        description = t(
          'findings.retestPanel.startedDescVersion',
          'A fingerprint scan is reading the software version again. The version it reads decides the result.'
        )
      } else if (check) {
        description = t(
          'findings.retestPanel.startedDescCheck',
          "The finding's retest check is running against its target."
        )
      } else {
        description = t(
          'findings.retestPanel.startedDesc',
          'The template that found this issue is running again against its target.'
        )
      }
      toast.success(t('findings.retestPanel.started', 'Retest started'), { description })
    } catch (error) {
      toast.error(
        getErrorMessage(error, t('findings.retestPanel.startFailed', 'Could not start the retest'))
      )
    }
  }

  return {
    retestable: data?.can_retest === true,
    strategy,
    reason: data?.reason,
    activeCheck,
    list,
    latest,
    running,
    busy: isMutating || running,
    check,
    loading: checkLoading || retestsLoading,
    request,
  }
}

/** What a retest does, in one sentence, from the server's strategy. */
export function retestWhy(
  t: Translate,
  strategy: RetestStrategy | undefined,
  checkName: string | undefined,
  fallbackRule: string | undefined
): string {
  if (checkName) {
    return t(
      'findings.proof.retestWhyCheck',
      "Runs the custom check {name} against this finding's target.",
      { name: checkName }
    )
  }
  if (strategy?.kind === 'version_recheck') {
    return t(
      'findings.proof.retestWhyVersion',
      'Runs {tool} on the asset again to read the {product} version and compares it with the affected range of {rule}.',
      {
        tool: strategy.tool ?? '',
        product: strategy.product || t('findings.retestPanel.theSoftware', 'software'),
        rule: strategy.rule ?? '',
      }
    )
  }
  const rule = strategy?.rule || fallbackRule
  return rule
    ? t('findings.proof.retestWhyRule', "Re-runs {rule} against this finding's target.", { rule })
    : t('findings.verification.help.retest', 'Re-runs the check that found it against its target.')
}

/** How a retest reads as a state: passed, failed, running, or neither (inconclusive). */
export function retestVerdict(
  rt: FindingRetest | undefined
): 'passed' | 'failed' | 'running' | null {
  if (!rt) return null
  if (rt.kind === 'manual') {
    if (rt.manual_result === 'passed') return 'passed'
    if (rt.manual_result === 'failed' || rt.manual_result === 'partial') return 'failed'
    if (rt.manual_result === 'pending' || rt.manual_result === 'in_progress') return 'running'
    return null
  }
  if (rt.status === 'pending') return 'running'
  if (rt.outcome === 'confirmed_fixed') return 'passed'
  if (rt.outcome === 'still_vulnerable' || rt.outcome === 'still_exposed_elsewhere') return 'failed'
  return null
}

/** One line for the latest retest: its label and when. */
export function RetestSummary({ retest }: { retest: FindingRetest }) {
  const { t } = useTranslation()
  const meta = metaFor(retest, t)
  return (
    <span data-slot="retest-summary">
      {t('findings.proof.lastResult', 'Last result:')}{' '}
      <span className="font-medium text-foreground">{meta.label}</span>{' '}
      <RelativeTime date={retest.completed_at ?? retest.created_at} past className="text-xs" />
    </span>
  )
}

/** The latest retest in full (evidence, run, help) and the earlier attempts one line each. */
export function RetestHistory({
  findingId,
  list,
  check,
}: {
  findingId: string
  list: FindingRetest[]
  check: RetestCheck | null
}) {
  const { t } = useTranslation()
  const latest = list[0]
  if (!latest) {
    return (
      <p className="text-sm text-muted-foreground">
        {t('findings.proof.noRetestYet', 'Not retested yet.')}
      </p>
    )
  }
  return (
    <div className="space-y-3">
      <RetestLine retest={latest} findingId={findingId} check={check} />
      {list.length > 1 && (
        <div className="space-y-1" data-slot="retest-history">
          <p className="text-xs font-medium text-muted-foreground">
            {t('findings.retestPanel.earlier', 'Earlier attempts')}
          </p>
          <ul className="space-y-1">
            {list.slice(1, 6).map((rt) => {
              const meta = metaFor(rt, t)
              const digest = (rt as FindingRetestWithCheck).check_digest
              return (
                <li key={rt.id} className="flex min-w-0 items-center gap-2 text-xs">
                  <Badge variant="secondary" className={cn('shrink-0 font-medium', meta.className)}>
                    {meta.label}
                  </Badge>
                  {rt.reason && (
                    <span
                      className="min-w-0 flex-1 truncate text-muted-foreground"
                      title={toDisplayText(rt.reason, 600)}
                    >
                      {toDisplayText(rt.reason, 160)}
                    </span>
                  )}
                  {digest && (
                    <span className="shrink-0 font-mono text-muted-foreground" title={digest}>
                      {shortDigest(digest)}
                    </span>
                  )}
                  <RelativeTime
                    date={rt.completed_at ?? rt.created_at}
                    className="ml-auto shrink-0 text-xs text-muted-foreground"
                  />
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </div>
  )
}

/**
 * "Checked with custom check <name> (sha256:abcdef123456)" for a retest that
 * ran the finding's retest check. The name is the current check's when the
 * ids match; an older, replaced check shows its digest only.
 */
export function RetestCheckProvenance({
  retest,
  check,
}: {
  retest: FindingRetestWithCheck
  check: RetestCheck | null
}) {
  const { t } = useTranslation()
  if (!retest.retest_check_id) return null
  const name =
    check && check.id === retest.retest_check_id ? toDisplayText(check.template_name, 200) : ''
  const digest = shortDigest(retest.check_digest)
  return (
    <p className="text-xs text-muted-foreground" data-slot="retest-check-provenance">
      {name
        ? t('findings.retestPanel.checkedWith', 'Checked with custom check {name}', { name })
        : t('findings.retestPanel.checkedWithUnnamed', 'Checked with a custom check')}
      {digest && (
        <span className="font-mono" title={retest.check_digest}>
          {' '}
          ({digest})
        </span>
      )}
    </p>
  )
}

function RetestLine({
  retest,
  findingId,
  check,
}: {
  retest: FindingRetest
  findingId: string
  check: RetestCheck | null
}) {
  const { t } = useTranslation()
  const meta = metaFor(retest, t)
  const manual = retest.kind === 'manual'
  const [open, setOpen] = useState(false)
  const { hasPermission } = usePermissions()
  // The run holds the retest's tasks and their logs (Scans > Runs).
  const runId = retest.run_id
  const runLink = runId && hasPermission('scans:read') ? safeHref(runHref(runId)) : undefined
  return (
    <div className="space-y-1" data-slot="retest-latest">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="secondary" className={cn('font-medium', meta.className)}>
          {retest.status === 'pending' && <Loader2 className="h-3 w-3 animate-spin" />}
          {meta.label}
        </Badge>
        <RelativeTime date={retest.completed_at ?? retest.created_at} past className="text-xs" />
        {retest.requested_by_name && (
          <span className="text-xs break-words text-muted-foreground">
            {t('findings.retestPanel.askedBy', 'Asked by {name}', {
              name: toDisplayText(retest.requested_by_name, 100),
            })}
          </span>
        )}
        {retest.trigger === 'auto' && (
          <span className="text-xs text-muted-foreground">
            {t('findings.retestPanel.auto', 'auto')}
          </span>
        )}
        {retest.status === 'completed' && !manual && (
          <button
            type="button"
            className="text-xs text-muted-foreground underline-offset-2 hover:underline"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
          >
            {open
              ? t('findings.retestPanel.hideEvidence', 'Hide evidence')
              : t('findings.retestPanel.viewEvidence', 'View evidence')}
          </button>
        )}
        {runLink && (
          <Link
            href={runLink}
            className="text-xs text-muted-foreground underline-offset-2 hover:underline"
          >
            {t('findings.retestPanel.viewRun', 'View run')}
          </Link>
        )}
      </div>
      {retest.reason && (
        <p className="text-xs text-muted-foreground">{toDisplayText(retest.reason, 600)}</p>
      )}
      {(retest.outcome === 'inconclusive' || retest.outcome === 'still_exposed_elsewhere') &&
        INCONCLUSIVE_HELP[retest.reason_code ?? ''] && (
          <p className="text-xs text-muted-foreground" data-slot="retest-inconclusive-help">
            {t(
              `findings.retestPanel.help.${retest.reason_code}.text`,
              INCONCLUSIVE_HELP[retest.reason_code ?? ''].text
            )}{' '}
            {t(
              `findings.retestPanel.help.${retest.reason_code}.fix`,
              INCONCLUSIVE_HELP[retest.reason_code ?? ''].fix
            )}
          </p>
        )}
      <RetestCheckProvenance retest={retest} check={check} />
      {manual && retest.notes && (
        <p className="text-xs text-muted-foreground whitespace-pre-line">
          {toDisplayText(retest.notes, 600)}
        </p>
      )}
      {open && <RetestEvidence findingId={findingId} retestId={retest.id ?? ''} />}
    </div>
  )
}

/** The attempt's proof: what the re-run requested and what came back. */
function RetestEvidence({ findingId, retestId }: { findingId: string; retestId: string }) {
  const { t } = useTranslation()
  const { data, isLoading } = useFindingEvidenceItems(findingId, retestId)
  const items = data?.data ?? []
  if (isLoading)
    return (
      <p className="text-xs text-muted-foreground">
        {t('findings.retestPanel.loadingEvidence', 'Loading evidence…')}
      </p>
    )
  if (items.length === 0) {
    return (
      <p className="text-xs text-muted-foreground">
        {t(
          'findings.retestPanel.noEvidence',
          'The sensor reported no request evidence for this attempt.'
        )}
      </p>
    )
  }
  return <FindingEvidenceItems findingId={findingId} items={items} className="pt-1" />
}
