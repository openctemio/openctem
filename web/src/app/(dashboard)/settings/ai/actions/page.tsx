'use client'

import { Main } from '@/components/layout'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useAIUseCases } from '@/features/ai-triage/api/use-ai-use-cases'
import { useAIActs } from '@/features/mcp-oauth/api/ai-acts'
import { AIActsForm } from '@/features/mcp-oauth/components/ai-acts-form'
import { ErrorState, PageHeader, PageStack, ReadOnlyNotice } from '@/features/shared'
import { useCanMutate } from '@/lib/permissions'

/** Settings > When AI has to ask: one choice for the whole organization. */
export default function AIActionsPage() {
  const { t } = useTranslation()
  const canEdit = useCanMutate('PUT /api/v1/mcp-access/acts')
  const { data, error, mutate } = useAIActs()
  const { data: useCases } = useAIUseCases(true)
  const triageConfirms = !!useCases?.items.some(
    (u) => u.use_case === 'triage' && u.effective_mode === 'auto_apply'
  )
  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('mcp.acts.title', 'When AI has to ask')}
          description={t(
            'mcp.acts.description',
            'AI has the rights of the person it works for, never more.'
          )}
        />
        {!canEdit && (
          <ReadOnlyNotice
            reason={t(
              'settings.ai.readOnly',
              'Only owners and administrators can change this setting.'
            )}
          />
        )}
        {data ? (
          <AIActsForm acts={data} canEdit={canEdit} triageConfirms={triageConfirms} />
        ) : error ? (
          <ErrorState
            title={t('mcp.acts.title', 'When AI has to ask')}
            error={error}
            onRetry={() => void mutate()}
          />
        ) : (
          <div className="space-y-2" aria-busy="true">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-14 w-full" />
          </div>
        )}
      </PageStack>
    </Main>
  )
}
