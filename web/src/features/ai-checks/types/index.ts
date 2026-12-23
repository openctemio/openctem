/**
 * An AI check of many findings, as the API sends it
 * (API docs: server/docs/specs/ai-check-findings.md). The server decides
 * everything a reader may do and see: `actions` lists what this reader may
 * press, and every count holds only the findings they may open.
 */

export type CheckState =
  'preparing' | 'ready' | 'in_line' | 'trial' | 'review' | 'running' | 'done' | 'stopped'

/** Why a check stands still. `model_away` and `budget` go on by themselves. */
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

export type CheckAction =
  | 'start'
  | 'judge'
  | 'run'
  | 'pause'
  | 'continue'
  | 'stop'
  | 'change'
  | 'takeover'
  | 'decide'
  | 'export'

/** How far the AI may go: only its opinion, or everything prepared for a person's decision. */
export type CheckLevel = 'advise' | 'prepare'

export type Verdict = 'real' | 'likely_false_positive' | 'cannot_tell'
export type Judgement = 'real' | 'false_positive' | 'cannot_tell'

export interface CheckFinding {
  id: string
  title: string
  location?: string
  severity: string
}

export interface FirstPart {
  kinds: { kind: string; false_positives: number; looked_at: number; overturned: number }[]
}

export interface AICheck {
  id: string
  state: CheckState
  started_by: { id: string; name: string }
  connection: string
  data_sent: string[]
  level: CheckLevel
  hours: { from: string; to: string; zone: string } | null
  limit_tokens: number
  used_tokens: number
  /** Its place while another check of the organization runs. */
  position: number | null
  held: { reason: HeldReason; since: string; last_try: string | null } | null
  slow: { reason: 'too_many_waiting'; since: string } | null
  now: (CheckFinding & { since: string })[]
  counts: {
    total: number
    questions: number
    answered: number
    failed: number
    waiting: number
    left_out: number
  }
  left_out: { reason: string; count: number }[]
  progress: {
    done: number
    for_people: { real: number; likely_false_positive: number }
    stuck: { information_missing: number; no_answer: number }
  }
  /** `seconds` is null while the speed of the connection is not known. */
  estimate: { tokens: number; seconds: number | null; fits: boolean } | null
  budget: { limit: number; used: number; left: number }
  trial: { size: number; judged: number }
  first_500?: FirstPart | null
  ends_about: string | null
  actions: CheckAction[]
}

export interface AnswerReason {
  text: string
  quote: string
  field: string
  /** Characters in the field; null when the finding's text has changed since. */
  start: number | null
  end: number | null
}

export interface CheckAnswer {
  verdict: Verdict
  reasons: AnswerReason[]
  missing: string[]
  second?: { asked: boolean; agrees: boolean | null }
  together_with?: number
  at?: string
  model?: string
}

export interface TrialItem {
  finding: CheckFinding
  judged: boolean
  judgement: Judgement | null
  /** Only after a person has judged the finding. */
  answer: CheckAnswer | null
}

export interface TrialKind {
  kind: string
  judged: number
  agree: number
  false_positives: number
  /** The AI called them a likely false positive, the person called them real. */
  but_real: number
  left: number
  says: 'good' | 'bad' | 'too_little'
}

export interface TrialSummary {
  kinds: TrialKind[]
  differ: TrialItem[]
  mostly_cannot_tell: boolean
}

export interface CheckGroup {
  key: string
  tool: string
  check_name: string
  verdict: Verdict
  /** The weak parameter of web findings ("query:b"); '' when there is none. */
  parameter: string
  findings: number
  answers: number
  severities: Record<string, number>
  kev: number
  missing: string[]
  viewer: { name: string; since: string } | null
  decided: { by: string; at: string; counts: Record<string, number> } | null
  other_answers: Partial<Record<Verdict, number>>
  reasons: { key: string; quote: string; findings: number }[]
  /** Too many different reasons for one decision: it is taken reason by reason. */
  per_reason: boolean
  sample: string[]
  /** Findings this reader has opened. */
  opened: string[]
}
