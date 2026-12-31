/**
 * An AI check of many findings, as the API sends it
 * (API docs: server/docs/specs/ai-check-findings.md). The server decides
 * everything a reader may do and see: `actions` lists what this reader may
 * press, and every count holds only the findings they may open.
 */

export type CheckState =
  'preparing' | 'ready' | 'in_line' | 'trial' | 'review' | 'running' | 'done' | 'stopped'

/** Why a check stands still. `model_away`, `provider` and `budget` go on by themselves. */
export type HeldReason =
  | 'person'
  | 'budget'
  | 'limit'
  | 'answers_fail'
  | 'provider'
  | 'model_away'
  | 'not_allowed'
  | 'no_access'
  | 'connection_changed'
  | 'first_500'
  | 'not_opened'

export type CheckAction =
  | 'start'
  | 'judge'
  | 'enlarge'
  | 'run'
  | 'suspend'
  | 'reactivate'
  | 'cancel'
  | 'change'
  | 'claim'
  | 'decide'

/** How far the AI may go: only its opinion, or everything prepared for a person's decision. */
export type CheckLevel = 'advise' | 'prepare'

export type Verdict = 'real' | 'likely_false_positive' | 'cannot_tell'

/** The hours in which a check asks: HH:MM in the named time zone. */
export interface CheckHours {
  from: string
  to: string
  zone: string
}

/** What people made of the likely false positives of one kind. */
export interface LookedAt {
  kind: string
  false_positives: number
  looked_at: number
  overturned: number
}

export interface CheckListItem {
  id: string
  state: CheckState
  held?: HeldReason
  started_by?: string
  started_by_name?: string
  created_at: string
  ended_at?: string
}

export interface CheckList {
  data: CheckListItem[]
  total: number
  page: number
  per_page: number
  total_pages: number
}

export interface AICheck {
  id: string
  state: CheckState
  held?: HeldReason
  held_since?: string
  /** Only while held for `model_away` or `provider`: when the model is asked again. */
  tries_again_at?: string
  /** Much finished work waits for people, so fewer are asked at once. Not a stop. */
  slow: boolean
  level: CheckLevel
  /** Also asks findings without stored code or proof; false: they are left out. */
  ask_without_proof?: boolean
  /** Absent: day and night. */
  hours?: CheckHours
  kinds: string[]
  started_by?: string
  started_by_name?: string
  runs_for?: string
  runs_for_name?: string
  model?: string
  /** 0: not set yet; the check cannot be started before. */
  limit_tokens: number
  used_tokens: number
  /** Findings of the trial that still wait for the person. */
  trial_left: number
  /** Its place while another check of the organization runs. */
  position?: number
  counts: {
    total: number
    answered: number
    failed: number
    in_queue: number
    /** Of those in the queue: at the model now, and waiting for their turn there. */
    asking?: number
    in_line?: number
    waiting: number
    left_out: number
    left_out_reasons: Record<string, number> | null
    /** How many were asked without an answer to use, per failure code. */
    failed_reasons?: Record<string, number> | null
    /** Without the answers of the trial that nobody has judged. */
    verdicts: Partial<Record<Verdict, number>> | null
    /** The AI was not asked: the value of a password, key or token is hidden. */
    value_hidden?: number
  }
  estimate?: {
    questions: number
    tokens: number
    measured: boolean
    /** Tokens left this month; absent without a limit. */
    budget_left?: number
    /** Tokens the month lacks for this work; 0 or absent: enough. */
    budget_short?: number
    budget_raised_by?: 'platform_administrator'
    /** budget_left is what is left of the organization's own limit for its own AI key. */
    budget_own?: boolean
    budget_renews_at?: string
    /** Tokens the work's own limit lacks. */
    limit_short?: number
    fits: boolean
    /** Findings the AI cannot call a false positive, per kind and reason. */
    no_false_positive?: NoFalsePositive[]
  }
  /** Working time still needed; the hours of the day are not counted in. */
  time?: { seconds_left: number | null; basis: 'last_hour' | 'trial' | 'earlier_check' | null }
  /** Answers a minute of work gave in the last hour; absent: not measured. */
  per_minute?: number
  last_answer_at?: string
  /** It waits for its hours and asks again then. */
  hours_open_at?: string
  /** At most 5 findings this reader may open that are at the model. */
  now?: AskedNow[]
  /** Findings this reader has to decide one by one, in all groups. */
  one_by_one_waiting?: number
  looked_at?: LookedAt[]
  /** What this reader may do now. */
  actions?: CheckAction[]
}

export interface AskedNow {
  finding_id: string
  title: string
  severity: string
  location?: string
  since: string
}

export interface NoFalsePositive {
  kind: string
  /** evidence_off and data_level are AI settings; the other two no setting changes. */
  reason:
    'evidence_off' | 'data_level' | 'not_recorded' | 'never' | 'value_hidden' | 'too_few_lines'
  findings: number
  of: number
}

export interface AnswerReason {
  text: string
  quote: string
  field: string
  /** The place of the quote in the text that was sent, in characters. */
  from: number
  to: number
}

export interface CheckAnswer {
  verdict: Verdict
  why?: string
  reasons?: AnswerReason[]
  missing?: string[]
  /** Texts that were too long: only the matching part was sent. */
  cut?: string[]
  /** The answer to the second, separate question about a dangerous finding. */
  second?: Verdict | ''
  model?: string
  at?: string
  /** How many findings got this one answer. */
  together?: number
  /** The finding has changed since: the answer no longer holds. */
  changed?: boolean
}

export interface TrialItem {
  finding_id: string
  title: string
  location?: string
  severity: string
  known_exploited: boolean
  kind: string
  /** The AI has answered, so the person can judge. */
  ready: boolean
  judgement?: Verdict
  /** Only after the person has judged the finding. */
  answer?: Verdict
}

export interface TrialKind {
  kind: string
  judged: number
  /** Those where the AI said real or likely false positive. */
  compared: number
  /** Out of `compared`. */
  agree: number
  /** Those where the AI cannot tell. */
  cannot_tell: number
  false_positives: number
  /** The AI called them a likely false positive, the person called them real. */
  but_real: number
  /** Findings of the kind still to ask. */
  left?: number
  /** none_false: enough agree, but the AI called none of them a false positive. */
  says: 'good' | 'bad' | 'too_little' | 'none_false'
}

export interface TrialSummary {
  kinds: TrialKind[]
  mostly_cannot_tell: boolean
}

/** A finding of a check without an answer of the AI. */
export interface UnansweredItem {
  finding_id: string
  title: string
  severity: string
  known_exploited: boolean
  kind: string
  location?: string
  outcome: 'failed' | 'left_out'
  /** A failure code, or why it was left out. */
  reason: string
}

export interface UnansweredPage {
  data: UnansweredItem[]
  total: number
  page: number
  per_page: number
}

export interface PersonAt {
  name: string
  at: string
}

export interface CheckGroup {
  key: string
  tool: string
  check_name: string
  /** The weak parameter of web findings ("query:b"). */
  parameter?: string
  verdict: Verdict
  /** Why the AI cannot tell. */
  why?: string
  findings: number
  /** Of these, the ones nobody has decided. */
  waiting: number
  answers: number
  severities: Record<string, number>
  known_exploited: number
  /** Findings of the same check of the tool that got another answer. */
  other_answers: Partial<Record<Verdict, number>>
  seen_by?: PersonAt
  decided_by?: PersonAt
}

export interface GroupPage {
  data: CheckGroup[]
  page: number
  per_page: number
  has_more: boolean
}

export interface GroupReason {
  key: string
  quote: string
  findings: number
  waiting: number
}

export interface GroupItem {
  finding_id: string
  title?: string
  location?: string
  reason: string
  quote?: string
  severity: string
  known_exploited: boolean
  waiting: boolean
  /** This reader has opened the AI's answer to it. */
  opened: boolean
}

/** A finding that is decided one by one, whichever group it is in. */
export interface SeriousItem extends GroupItem {
  /** The key of its group. */
  group: string
  answer: Verdict
}

export interface SeriousPage {
  items: SeriousItem[]
  total: number
  page: number
  per_page: number
}

export interface GroupView extends CheckGroup {
  items: GroupItem[]
  total: number
  page: number
  per_page: number
  reasons?: GroupReason[]
  /** Findings to open before the group, or the asked reason, is decided. */
  sample: GroupItem[]
  /** Too many different reasons for one decision: it is taken reason by reason. */
  per_reason: boolean
}

export type Choice = 'real' | 'false_positive'

export interface DecisionRequest {
  choice: Choice
  reason?: string
  finding_id?: string
  note?: string
  closure_reason?: string
  token?: string
}

export interface DecisionPreview {
  token?: string
  decide_now: number
  to_approval: number
  not_allowed: number
  /** Changed since the answer. */
  changed: number
  /** Too serious to dismiss together. */
  one_by_one: number
  remaining: number
  step_up_required: boolean
  note_min_length: number
}

export interface Decision {
  choice: Choice
  /** By outcome: `done`, `approval`, or why a finding was left. */
  counts: Record<string, number>
  /** Undoes a dismissal. */
  bulk_id?: string
}
