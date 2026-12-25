import type { AICheck, GroupItem, GroupView } from '../types'

/** A running check; made-up data. */
export function aiCheck(over: Partial<AICheck> = {}): AICheck {
  return {
    id: 'c1',
    state: 'running',
    slow: false,
    level: 'prepare',
    kinds: ['web', 'code'],
    started_by: 'u1',
    started_by_name: 'An',
    model: 'model-1',
    limit_tokens: 8_300_000,
    used_tokens: 2_300_000,
    trial_left: 0,
    counts: {
      total: 13_024,
      answered: 4_130,
      failed: 25,
      in_queue: 20,
      waiting: 3_300,
      left_out: 4_764,
      left_out_reasons: { kind_not_chosen: 4_764 },
      verdicts: { likely_false_positive: 1_905, real: 1_730, cannot_tell: 470 },
    },
    actions: [],
    ...over,
  }
}

export function item(id: string, over: Partial<GroupItem> = {}): GroupItem {
  return {
    finding_id: id,
    title: `Finding ${id}`,
    location: `src/${id}.go:1`,
    reason: 'r1',
    quote: 'ids := []string{"open"}',
    severity: 'medium',
    known_exploited: false,
    waiting: true,
    opened: false,
    ...over,
  }
}

export function groupView(over: Partial<GroupView> = {}): GroupView {
  return {
    key: 'g1',
    tool: 'semgrep',
    check_name: 'SQL query built from a string',
    verdict: 'likely_false_positive',
    findings: 40,
    waiting: 40,
    answers: 4,
    severities: { medium: 40 },
    known_exploited: 0,
    other_answers: {},
    items: [],
    total: 40,
    page: 1,
    per_page: 100,
    reasons: [],
    sample: [],
    per_reason: false,
    ...over,
  }
}
