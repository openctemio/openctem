import type { Choice, Decision, DecisionPreview } from '../types'

type T = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/** What a decision would do, one sentence for each part that has findings. */
export function previewSentences(t: T, p: DecisionPreview, choice: Choice): string[] {
  const lines: [number, string][] = [
    [
      p.decide_now,
      choice === 'false_positive'
        ? t(
            'aiWork.preview.false',
            '{count, plural, one {# is} other {# are}} marked as false positive now.',
            {
              count: p.decide_now,
            }
          )
        : t('aiWork.preview.real', '{count, plural, one {# is} other {# are}} confirmed now.', {
            count: p.decide_now,
          }),
    ],
    [
      p.to_approval,
      t(
        'aiWork.preview.approval',
        "{count, plural, one {Needs} other {Need}} a second person's approval: {count, plural, one {# finding} other {# findings}}.",
        {
          count: p.to_approval,
        }
      ),
    ],
    [
      p.one_by_one,
      t(
        'aiWork.preview.oneByOne',
        '{count, plural, one {# stays} other {# stay}}: Critical, High and known exploited ones are decided one by one.',
        { count: p.one_by_one }
      ),
    ],
    [
      p.changed,
      t(
        'aiWork.preview.changed',
        '{count, plural, one {# stays} other {# stay}}: changed since the AI looked.',
        {
          count: p.changed,
        }
      ),
    ],
    [
      p.not_allowed,
      t(
        'aiWork.preview.notAllowed',
        '{count, plural, one {# stays} other {# stay}}: the rules do not allow it.',
        {
          count: p.not_allowed,
        }
      ),
    ],
    [
      p.remaining,
      t(
        'aiWork.preview.remaining',
        '{count, plural, one {# waits} other {# wait}} for the next round: 500 at a time.',
        {
          count: p.remaining,
        }
      ),
    ],
  ]
  const out = lines.filter(([n]) => n > 0).map(([, text]) => text)
  return out.length > 0 ? out : [t('aiWork.preview.nothing', 'Nothing is left to decide here.')]
}

/** What came of it, for the notice after the decision. */
export function decisionSentence(t: T, d: Decision): { ok: boolean; text: string } {
  const { done = 0, approval = 0, ...left } = d.counts
  const skipped = Object.values(left).reduce((a, b) => a + b, 0)
  const parts = [
    done > 0 && t('aiWork.decided.done', '{count} decided.', { count: done }),
    approval > 0 &&
      t('aiWork.decided.approval', '{count} sent to a second person.', { count: approval }),
    skipped > 0 && t('aiWork.decided.left', '{count} left unchanged.', { count: skipped }),
  ].filter((s): s is string => Boolean(s))
  return {
    ok: done + approval > 0,
    text: parts.join(' ') || t('aiWork.preview.nothing', 'Nothing is left to decide here.'),
  }
}
