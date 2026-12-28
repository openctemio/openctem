'use client'

/**
 * What the AI says of a finding, with the evidence it quotes. All of it is
 * text of a model about scanner output: shown as plain text, never as markup.
 */
import { useTranslation } from '@/context/i18n-provider'
import { AIBadge } from '@/features/shared/components/ai-badge'
import { UntrustedTextBlock } from '@/features/shared/components/untrusted-text-block'
import { toDisplayText } from '@/lib/untrusted-text'
import { notAsked, sentTextLabel, verdictLabel, whyLabel } from '../lib/kinds'
import type { CheckAnswer } from '../types'

export function AnswerPanel({ answer }: { answer: CheckAnswer }) {
  const { t } = useTranslation()
  return (
    <section
      className="bg-card rounded-lg border p-4"
      aria-label={t('aiWork.answer.label', 'What the AI says')}
    >
      <AnswerBody answer={answer} badge />
    </section>
  )
}

/** The answer alone, for a place that has its own frame and says it is of the AI. */
export function AnswerBody({
  answer,
  badge = false,
  heading = true,
}: {
  answer: CheckAnswer
  badge?: boolean
  /** false where the place already says the answer in words. */
  heading?: boolean
}) {
  const { t } = useTranslation()
  const reasons = answer.reasons ?? []
  const missing = answer.missing ?? []
  const cut = [
    ...new Set(
      (answer.cut ?? []).map((c) => sentTextLabel(t, c) ?? t('aiWork.sent.other', 'other text'))
    ),
  ]
  return (
    <div className="space-y-3">
      {heading && (
        <div className="flex flex-wrap items-center gap-2">
          {badge && !notAsked(answer) && <AIBadge source="ai_builtin" />}
          <span className="text-sm font-semibold">{verdictLabel(t, answer.verdict)}</span>
        </div>
      )}
      {answer.changed && (
        <p className="text-sm font-medium" role="status">
          {t(
            'aiWork.answer.changed',
            'The finding has changed since. This answer does not hold any more.'
          )}
        </p>
      )}
      {answer.verdict === 'cannot_tell' && <p className="text-sm">{whyLabel(t, answer.why)}</p>}
      {reasons.map((r, i) => (
        <div key={i} className="space-y-1.5">
          <p dir="auto" className="text-sm [unicode-bidi:isolate]">
            {toDisplayText(r.text, 1000)}
          </p>
          {r.quote && (
            <UntrustedTextBlock
              text={r.quote}
              label={t('aiWork.answer.quote', 'Evidence the AI quotes')}
              collapseLines={12}
            />
          )}
        </div>
      ))}
      {missing.length > 0 && (
        <p className="text-muted-foreground text-sm">
          {t('aiWork.answer.missing', 'Missing: {list}', {
            list: missing.map((m) => sentTextLabel(t, m) ?? toDisplayText(m, 60)).join(', '),
          })}
        </p>
      )}
      {cut.length > 0 && (
        <p className="text-muted-foreground text-sm">
          {t(
            'aiWork.answer.cut',
            'Too long to send whole. The AI saw only the matching part of: {list}.',
            { list: cut.join(', ') }
          )}
        </p>
      )}
      {(answer.together ?? 0) > 1 && (
        <p className="text-muted-foreground text-xs">
          {t(
            'aiWork.answer.together',
            'The same answer holds for {count, plural, one {# finding} other {# findings that are the same}}.',
            { count: answer.together ?? 0 }
          )}
        </p>
      )}
      {answer.second && (
        <p className="text-muted-foreground text-xs">
          {answer.second === answer.verdict
            ? t('aiWork.answer.twice', 'Asked twice, separately. Same answer both times.')
            : t('aiWork.answer.twiceDiffer', 'Asked twice, separately. The answers differ.')}
        </p>
      )}
    </div>
  )
}
