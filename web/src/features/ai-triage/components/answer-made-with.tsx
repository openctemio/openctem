'use client'

import { HintText } from '@/components/ui/hint-text'
import { useTranslation } from '@/context/i18n-provider'
import {
  DetailDisclosure,
  DetailField,
  DetailFieldGrid,
} from '@/features/shared/components/detail-sheet'
import { useFormatList } from '@/lib/format-list'
import { toDisplayText } from '@/lib/untrusted-text'
import type { AIProviderKind } from '../api/use-ai-settings'
import { PROVIDER_LABEL } from '../lib/provider-label'
import { ceilingHint, ceilingName, maskedKindList } from '../lib/setting-words'
import type { AnswerSettings } from '../types'

/**
 * What an AI answer was made with, on one line that opens (API docs:
 * specs/ai-answer-settings.md). The API sends it only with ai_triage:read and
 * for answers it was kept for; without it nothing renders.
 */
export function AnswerMadeWith({ settings }: { settings?: AnswerSettings }) {
  const { t } = useTranslation()
  const formatList = useFormatList()
  if (!settings) return null
  const provider = PROVIDER_LABEL[settings.provider as AIProviderKind]
  const ceiling = ceilingName(t, settings.ceiling)
  const hint = ceilingHint(t, settings.ceiling)
  return (
    <DetailDisclosure summary={t('aiWork.madeWith.title', 'What it was answered with')}>
      <DetailFieldGrid className="mt-3">
        <DetailField label={t('aiWork.madeWith.product', 'Product version')}>
          {toDisplayText(settings.product, 80)}
        </DetailField>
        <DetailField label={t('aiWork.madeWith.provider', 'Provider')}>
          {provider ? t(...provider) : toDisplayText(settings.provider, 80)}
        </DetailField>
        <DetailField label={t('aiWork.madeWith.model', 'Model')}>
          {toDisplayText(settings.model, 128)}
        </DetailField>
        <DetailField label={t('settings.ai.useCases.ceiling', 'Most sensitive data sent')}>
          {hint ? (
            <HintText hint={hint} srHint={hint}>
              {ceiling}
            </HintText>
          ) : (
            ceiling
          )}
        </DetailField>
        <DetailField label={t('aiWork.madeWith.masked', 'Masked')} full>
          {formatList(maskedKindList(t, settings.masked ?? [])) ||
            t('aiWork.madeWith.nothing', 'Nothing')}
        </DetailField>
      </DetailFieldGrid>
    </DetailDisclosure>
  )
}
