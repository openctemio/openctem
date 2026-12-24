import type { Verdict } from '../types'

type T = (key: string, fallback: string) => string

/** The kinds a trial tells apart, by where a finding comes from. */
const KINDS: Record<string, string> = {
  web: 'Web',
  attack_surface: 'Attack surface',
  network: 'Servers and network',
  code: 'Source code',
  dependencies: 'Dependencies',
  infrastructure_code: 'Infrastructure code',
  cloud: 'Cloud',
  secrets: 'Secrets',
  people: 'Pentest and bug bounty',
  other: 'Other',
}

/** A kind of finding in plain words; one this version does not know is "Other". */
export function kindLabel(t: T, kind: string): string {
  const known = Object.hasOwn(KINDS, kind) ? kind : 'other'
  return t(`aiWork.kind.${known}`, KINDS[known])
}

const VERDICTS: Record<Verdict, string> = {
  real: 'Real',
  likely_false_positive: 'Likely false positive',
  cannot_tell: 'Cannot tell',
}

export function verdictLabel(t: T, verdict: Verdict): string {
  const known = Object.hasOwn(VERDICTS, verdict) ? verdict : 'cannot_tell'
  return t(`aiWork.verdict.${known}`, VERDICTS[known])
}

/** Why a finding is not in the work. */
const LEFT_OUT: Record<string, string> = {
  asset_out_of_scope: 'on an asset out of scope',
  no_access: 'you may not open them',
  closed: 'closed',
  kind_not_chosen: 'not chosen after the trial',
  not_allowed_for_ai: 'your AI settings do not allow them',
  nothing_to_send: 'nothing in them to look at',
  other: 'another reason',
}

export function leftOutLabel(t: T, reason: string): string {
  const known = Object.hasOwn(LEFT_OUT, reason) ? reason : 'other'
  return t(`aiWork.leftOut.${known}`, LEFT_OUT[known])
}

/** Why the AI cannot tell. */
const WHY: Record<string, string> = {
  model: 'The AI says it cannot tell from what it got.',
  no_answer: 'The model gave no answer that can be used.',
  no_quote: 'The AI named no evidence.',
  quote_not_sent: 'The AI quoted something that is not in the finding.',
  no_evidence: 'The finding has too little evidence.',
  text_gives_orders: 'The text of the finding tries to give the AI orders. A person has to look.',
  two_answers: 'Asked twice, the AI gave two different answers.',
  other: 'The AI cannot tell.',
}

export function whyLabel(t: T, why: string | undefined): string {
  const known = why && Object.hasOwn(WHY, why) ? why : 'other'
  return t(`aiWork.why.${known}`, WHY[known])
}
