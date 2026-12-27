'use client'

import { useTranslation } from '@/context/i18n-provider'
import {
  DetailDisclosure,
  DetailField,
  DetailFieldGrid,
} from '@/features/shared/components/detail-sheet'
import { toDisplayText } from '@/lib/untrusted-text'
import type { AIProviderKind } from '../api/use-ai-settings'
import { PROVIDER_LABEL } from '../lib/provider-label'
import { ceilingName, maskedKindName } from '../lib/setting-words'
import type { AnswerSettings } from '../types'

/**
 * What an AI answer was made with, on one line that opens (API docs:
 * specs/ai-answer-settings.md). The API sends it only with ai_triage:read and
 * for answers it was kept for; without it nothing renders.
 */
export function AnswerMadeWith({ settings }: { settings?: AnswerSettings }) {
  const { t } = useTranslation()
  if (!settings) return null
  const provider = PROVIDER_LABEL[settings.provider as AIProviderKind]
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
        <DetailField label={t('aiWork.madeWith.ceiling', 'Data allowed to be sent')}>
          {ceilingName(t, settings.ceiling)}
        </DetailField>
        <DetailField label={t('aiWork.madeWith.masked', 'Masked')} full>
          {(settings.masked ?? []).map((kind) => maskedKindName(t, kind)).join(', ') ||
            t('aiWork.madeWith.nothing', 'Nothing')}
        </DetailField>
      </DetailFieldGrid>
    </DetailDisclosure>
  )
}
