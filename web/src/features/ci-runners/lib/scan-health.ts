/**
 * Why a CI pipeline or run is degraded, in plain words: which scanner failed,
 * why (the fixed reason word the CI runner sends with each capability), and
 * what to do. The API sends the scanner states it got (scan_problems on a
 * verdict, scan_health on a pipeline); a runner that sends only a failure
 * count gives no names, and the job log then says which scanner failed.
 */

import { HEALTH_REASON_LABEL } from './pipeline'

/** A translator shaped like the console's `t()`. */
type Translate = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/** One capability the job reported as not clean. */
export interface ScanProblem {
  name?: string
  tool?: string
  state?: string
  reason?: string
}

/** What each state the CI runner sends means (scans.ci.scanProblem.state.<state>). */
export const SCAN_PROBLEM_STATE_LABEL: Record<string, string> = {
  failed: 'failed',
  partial: 'stopped part way; what it found before failing was uploaded, marked partial',
  not_uploaded: 'ran, but its results did not reach {product}',
  missing: 'did not run: the job recorded no result for it',
  failed_earlier:
    'failed in an earlier attempt of this pipeline run, and no report of it arrived since',
}

/**
 * What each reason word means and what to do (scans.ci.scanProblem.reason.<word>).
 * HTTP status words (http_401, http_413, ...) share one entry.
 */
export const SCAN_PROBLEM_REASON_HELP: Record<string, string> = {
  scan_failed:
    'the scanner exited with an error. Open the job log for its message: a wrong scanner setting, for example, shows there.',
  timeout:
    'the scanner ran out of time. Raise the job timeout or narrow what it scans (paths, excluded folders).',
  redaction_failed:
    'its output could not be cleaned of secrets, so nothing was sent. Open the job log for the file it stopped on.',
  cache_in_checkout:
    'the scanner cache is inside the repository checkout. Move the cache folder outside the checkout.',
  tool_missing:
    'its tool is not installed on the runner. Use the image for this capability from the Pipeline snippet, or install the tool in your own image.',
  no_oidc:
    'the job has no OIDC token, so it cannot report. Give the job an ID token (GitLab: id_tokens; GitHub: permissions id-token: write), as in the Pipeline snippet.',
  not_configured:
    'reporting to {product} is not set up in the job. Copy the variables from the Pipeline snippet.',
  refused:
    '{product} refused the upload. Check the trust configuration admits this job, then run it again.',
  network:
    'the upload could not reach {product}. Check that the runner can reach the platform address.',
  http: '{product} answered the upload with an error ({status}). Open the job log for the message.',
  error:
    '{product} could not store them. The verdict of this run says why.',
  unknown: 'the runner did not say why. Open the job log of this run for the scanner output.',
}

/** The help key of a reason word ("http" for http_<status>, "unknown" when absent or new). */
export function scanReasonKey(reason: string | undefined): string {
  if (!reason) return 'unknown'
  if (/^http_\d{3}$/.test(reason)) return 'http'
  return reason in SCAN_PROBLEM_REASON_HELP ? reason : 'unknown'
}

/**
 * One problem as a sentence: "Scanner sca (trivy) failed: the scanner ran
 * out of time. Raise the job timeout ...". An unknown state or reason word is
 * shown as sent (it is a short sanitized label).
 */
export function scanProblemText(p: ScanProblem, t: Translate): string {
  const name = p.name || 'unknown'
  const scanner = p.tool ? `${name} (${p.tool})` : name
  const raw = p.state || 'failed'
  const state = SCAN_PROBLEM_STATE_LABEL[raw]
    ? t(`scans.ci.scanProblem.state.${raw}`, SCAN_PROBLEM_STATE_LABEL[raw])
    : raw
  const key = scanReasonKey(p.reason)
  let why = t(`scans.ci.scanProblem.reason.${key}`, SCAN_PROBLEM_REASON_HELP[key], {
    status: p.reason?.replace(/^http_/, 'HTTP ') ?? '',
  })
  if (key === 'unknown' && p.reason) why = `${p.reason}. ${why}`
  return t('scans.ci.scanProblem.line', 'Scanner {scanner} {state}: {why}', {
    scanner,
    state,
    why,
  })
}

/** The outdated-runner explanation, with the version to move to. */
export function outdatedRunnerText(
  v: { sensor_version?: string; min_version?: string; latest_version?: string },
  t: Translate
): string {
  const current = v.sensor_version || t('scans.ci.scanProblem.unknownVersion', 'of unknown version')
  if (!v.min_version) {
    return t(
      'scans.ci.scanProblem.outdatedNoMin',
      'Runner {current} is older than the minimum supported version; update the image from the Pipeline snippet.',
      { current }
    )
  }
  return t(
    'scans.ci.scanProblem.outdated',
    'Runner {current} is older than the minimum {min}; update the image from the Pipeline snippet (recommended: {latest}).',
    { current, min: v.min_version, latest: v.latest_version || v.min_version }
  )
}

/**
 * The health reasons of a pipeline as sentences, for its drawer:
 * scanner_errors becomes one line per failed scanner (or a pointer to the
 * job log when the runner sent only a count), outdated_runner names the
 * versions.
 */
export function pipelineHealthLines(
  p: {
    health_reasons?: string[]
    sensor_version?: string
    min_version?: string
    latest_version?: string
    scan_health?: { scan_failures?: number; problems?: ScanProblem[] | null }
  },
  t: Translate
): string[] {
  const out: string[] = []
  for (const r of p.health_reasons ?? []) {
    if (r === 'scanner_errors') {
      const problems = p.scan_health?.problems ?? []
      if (problems.length > 0) {
        out.push(...problems.map((x) => scanProblemText(x, t)))
      } else {
        out.push(
          t(
            'scans.ci.scanProblem.countOnly',

            'Scanner failures in the last run: {count}. This runner does not say which scanner failed; open the job log of the last run, or update the runner so it reports each scanner.',
            { count: p.scan_health?.scan_failures ?? 1 }
          )
        )
      }
    } else if (r === 'outdated_runner') {
      out.push(outdatedRunnerText(p, t))
    } else {
      out.push(r)
    }
  }
  return out
}

/**
 * The short health reasons of a degraded pipeline for its list row
 * ("Scanners failed in the last run"); the drawer says which and why.
 */
export function healthReasonSummary(
  status: string | undefined,
  reasons: string[] | undefined,
  t: Translate
): string | undefined {
  if (status !== 'degraded' || !reasons?.length) return undefined
  return reasons
    .map((r) => (HEALTH_REASON_LABEL[r] ? t(`scans.ci.health.${r}`, HEALTH_REASON_LABEL[r]) : r))
    .join(', ')
}

/**
 * A run's scanner problems as sentences for its detail: one per scanner the
 * runner reported, or a pointer to the job log when it sent only a count.
 */
export function runScanLines(
  run: {
    scan_failures?: number
    verdict_detail?: { scan_problems?: ScanProblem[] | null } | null
  },
  t: Translate
): string[] {
  const problems = run.verdict_detail?.scan_problems ?? []
  if (problems.length > 0) return problems.map((x) => scanProblemText(x, t))
  if ((run.scan_failures ?? 0) > 0) {
    return [
      t(
        'scans.ci.scanProblem.runCountOnly',
        'This runner does not say which scanner failed; open the job log of this run, or update the runner so it reports each scanner.'
      ),
    ]
  }
  return []
}
