/**
 * "Is it in scope?": the decision path for one target, read from the scope
 * check's answer (POST /scope/check). Nothing here decides: the server's dry
 * run is the one authority. This only lays its answer out as the steps a
 * scan goes through, in order, and names the step that stopped it.
 *
 *   1 Platform rules   passed
 *   2 Out of scope     no rule matches
 *   3 In scope         *.example.com
 *   4 Proof            not needed here
 *   5 Runs on          zone Office            (only for a private target)
 */

import type { ApiScopeCheckResult } from '../api/scope-api.types'
import { scopeRefusalLabel, type Translate } from './scope-codes'

/** pass: the step let it through; stop: the step stopped it; skip: never reached. */
export type CheckStepState = 'pass' | 'stop' | 'skip'

export type CheckStepKey = 'platform' | 'out' | 'in' | 'proof' | 'runs'

export interface CheckStep {
  key: CheckStepKey
  label: string
  state: CheckStepState
  text: string
}

/** tested: scans run; undecided: in neither list; waiting: the entry needs approval. */
export type CheckVerdict = 'tested' | 'undecided' | 'waiting' | 'never' | 'blocked'

export interface CheckPath {
  verdict: CheckVerdict
  steps: CheckStep[]
}

/** Platform and safety rules: no tenant entry lifts them. */
const PLATFORM_CODES = new Set([
  'deny_list',
  'invalid_target',
  'not_one_target',
  'guardrailed',
  'provider_address',
])
/** The organization's own "never touch" rules. */
const OUT_CODES = new Set(['excluded', 'rejected', 'dependency'])
const PROOF_CODES = new Set(['proof_required'])
/** Where it would run from (private targets and their zones). */
const RUNS_CODES = new Set([
  'zone_none',
  'zone_no_sensor',
  'zone_sensor_mismatch',
  'vantage_out_of_scope',
  'unresolved',
])

function stepOf(code: string): CheckStepKey {
  if (PLATFORM_CODES.has(code)) return 'platform'
  if (OUT_CODES.has(code)) return 'out'
  if (PROOF_CODES.has(code)) return 'proof'
  if (RUNS_CODES.has(code)) return 'runs'
  // Every other answer is about the entry or the asset itself (no entry,
  // waiting, ended, paused, watch only, intensity...).
  return 'in'
}

const ORDER: CheckStepKey[] = ['platform', 'out', 'in', 'proof', 'runs']

/** Result fields the path reads; a refusal from an error's details has the same shape. */
export type CheckPathInput = Pick<ApiScopeCheckResult, 'allowed' | 'code' | 'via' | 'zone' | 'rule'>

/**
 * The path for one answer. `undecidedLabel` is what a target in neither list
 * gets under the organization's setting ("Not decided: full checks").
 */
export function checkPath(r: CheckPathInput, t: Translate, undecidedLabel: string): CheckPath {
  const labels: Record<CheckStepKey, string> = {
    platform: t('scope.path.platform', 'Platform rules'),
    out: t('scope.path.out', 'Out of scope'),
    in: t('scope.path.in', 'In scope'),
    proof: t('scope.path.proof', 'Proof'),
    runs: t('scope.path.runs', 'Runs on'),
  }
  const passed = t('scope.path.passed', 'Passed')

  if (r.allowed) {
    const pattern = r.via?.pattern ?? ''
    const steps: CheckStep[] = [
      { key: 'platform', label: labels.platform, state: 'pass', text: passed },
      {
        key: 'out',
        label: labels.out,
        state: 'pass',
        text: t('scope.path.noRule', 'No rule matches'),
      },
      {
        key: 'in',
        label: labels.in,
        state: 'pass',
        text:
          r.via?.kind === 'internal'
            ? t('scope.path.private', 'Private address, sent through its scan zone')
            : r.via?.kind === 'undecided'
              ? t('scope.check.via.undecided', 'Not decided: allowed by your setting')
              : pattern || t('scope.path.anEntry', 'A scope entry'),
      },
      {
        key: 'proof',
        label: labels.proof,
        state: 'pass',
        text:
          r.via?.proof === 'verified'
            ? t('scope.path.proved', 'Proved')
            : t('scope.path.notNeeded', 'Not needed here'),
      },
    ]
    if (r.zone?.name) {
      steps.push({
        key: 'runs',
        label: labels.runs,
        state: 'pass',
        text: t('scope.path.zone', 'Zone {zone}', { zone: r.zone.name }),
      })
    }
    return { verdict: 'tested', steps }
  }

  const code = r.code ?? ''
  const at = stepOf(code)
  const stopIndex = ORDER.indexOf(at)
  const pattern = r.rule?.pattern
  const stopText =
    code === 'no_entry'
      ? undecidedLabel
      : pattern
        ? `${scopeRefusalLabel(t, code)}: ${pattern}`
        : scopeRefusalLabel(t, code)
  const steps: CheckStep[] = ORDER.map((key, i) => {
    if (i < stopIndex) {
      return {
        key,
        label: labels[key],
        state: 'pass',
        text: key === 'out' ? t('scope.path.noRule', 'No rule matches') : passed,
      }
    }
    if (i === stopIndex) return { key, label: labels[key], state: 'stop', text: stopText }
    return {
      key,
      label: labels[key],
      state: 'skip',
      text: t('scope.path.notReached', 'Not checked'),
    }
  })
  // "Runs on" only matters for private targets: leave it out unless it stopped.
  const shown = at === 'runs' ? steps : steps.filter((s) => s.key !== 'runs')
  const verdict: CheckVerdict =
    code === 'no_entry'
      ? 'undecided'
      : code === 'entry_pending'
        ? 'waiting'
        : at === 'platform' || at === 'out'
          ? 'never'
          : 'blocked'
  return { verdict, steps: shown }
}
