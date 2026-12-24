'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { useAISettings } from '@/features/ai-triage/api/use-ai-settings'
import { isOwnAddress } from '@/lib/ai-connection'

/** With fewer questions the time lost while the number is found does not matter. */
const MANY_QUESTIONS = 1_000

/**
 * A model at an own address starts with few requests at the same time and finds
 * the number slowly, so for much work it is better chosen. Only for a reader who
 * can change it; it never holds the start back.
 */
export function ParallelNote({ questions, canChange }: { questions: number; canChange: boolean }) {
  const { t } = useTranslation()
  const { data } = useAISettings(canChange && questions > MANY_QUESTIONS)
  if (!data || data.source !== 'own' || !isOwnAddress(data.provider) || data.max_parallel)
    return null
  return (
    <div
      className="space-y-1 rounded-lg border p-4 text-sm"
      role="status"
      data-testid="ai-check-parallel"
    >
      <p>
        {t(
          'aiWork.ready.parallel',
          'Set "{name}" first. Otherwise this work can take several times longer.',
          { name: t('settings.ai.source.parallel', 'Requests at the same time') }
        )}
      </p>
      <Link href="/settings/ai" className="font-medium underline">
        {t('aiWork.action.connection', 'Open the AI settings')}
      </Link>
    </div>
  )
}
