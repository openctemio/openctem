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
  already_with_ai: 'already with AI',
  answered_since: 'answered after this work was prepared',
  no_access: 'you may not open them',
  closed: 'closed',
  kind_not_chosen: 'not chosen after the trial',
  not_allowed_for_ai: 'your AI settings do not allow them',
  nothing_to_send: 'nothing in them to look at',
  too_large: 'too large for the model',
  no_code: 'without stored code',
  nothing_recorded: 'without anything recorded by the scanner',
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
  value_hidden:
    'The AI was not asked: the value is hidden, so an example and a live password look the same. A person looks at each one.',
  too_few_lines: 'Too few lines of code are stored to call it a false positive.',
  other: 'The AI cannot tell.',
}

/** The value of a password, key or token is hidden: the server gave this answer, not the AI. */
export function notAsked(answer: { why?: string }): boolean {
  return answer.why === 'value_hidden'
}

export function whyLabel(t: T, why: string | undefined): string {
  const known = why && Object.hasOwn(WHY, why) ? why : 'other'
  return t(`aiWork.why.${known}`, WHY[known])
}

/** Why the AI can never call a finding a false positive. */
const NO_GROUND: Record<string, string> = {
  evidence_off: 'the AI gets nothing the scanner recorded.',
  data_level: 'the data level holds back the part that would show it.',
  not_recorded: 'the scanner recorded nothing that would show it.',
  never: 'leaked secrets, findings a person wrote and texts that give orders need a person.',
  value_hidden:
    'the AI is not asked: the value is hidden, so an example and a live password look the same.',
  too_few_lines: 'too few lines of code are stored to show it.',
  other: 'another reason.',
}

export function groundLabel(t: T, reason: string): string {
  const known = Object.hasOwn(NO_GROUND, reason) ? reason : 'other'
  return t(`aiWork.noGround.${known}`, NO_GROUND[known])
}

/** The texts of a finding the AI may get, by the server's name for them. */
const SENT: Record<string, { key: string; text: string }> = {
  'finding.title': { key: 'title', text: 'the title' },
  'finding.description': { key: 'description', text: 'the description' },
  'finding.message': { key: 'message', text: 'the message' },
  'finding.fix_advice': { key: 'fixAdvice', text: 'the advice for a fix' },
  'finding.package': { key: 'package', text: 'the package' },
  'finding.snippet': { key: 'code', text: 'the code' },
  'finding.context_snippet': { key: 'codeAround', text: 'the code around the line' },
  'finding.data_flow': { key: 'dataFlow', text: 'the steps of the data flow' },
  'finding.http_request': { key: 'request', text: 'the request' },
  'finding.http_response': { key: 'response', text: 'the response' },
  'finding.scanner_output': { key: 'output', text: 'the output of the tool' },
}

/** One of those texts in plain words; undefined for a name this version does not know. */
export function sentTextLabel(t: T, name: string): string | undefined {
  if (!Object.hasOwn(SENT, name)) return undefined
  return t(`aiWork.sent.${SENT[name].key}`, SENT[name].text)
}
