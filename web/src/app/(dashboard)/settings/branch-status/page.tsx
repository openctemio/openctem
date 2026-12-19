'use client'

import { useCallback, useState } from 'react'
import { Main } from '@/components/layout'
import { ErrorState, PageHeader, PageStack, SettingsSaveBar } from '@/features/shared'
import { Skeleton } from '@/components/ui/skeleton'
import {
  BranchStatusForm,
  useBranchStateSettings,
  type BranchStatusFormStatus,
} from '@/features/branch-status'
import { useTranslation } from '@/context/i18n-provider'
import { useCanMutate } from '@/lib/permissions'

const FORM_ID = 'branch-status-form'

export default function BranchStatusSettingsPage() {
  const { t } = useTranslation()
  const canEdit = useCanMutate('PUT /api/v1/organization/settings/branch-state')
  const { data, error, isLoading, mutate } = useBranchStateSettings()
  const [status, setStatus] = useState<BranchStatusFormStatus>({ dirty: false, submitting: false })
  const onStatusChange = useCallback((s: BranchStatusFormStatus) => setStatus(s), [])
  // Discard remounts the form on the saved value.
  const [resets, setResets] = useState(0)

  return (
    <Main>
      <PageStack width="form">
        <PageHeader
          title={t('settings.item.branch-status', 'Branch status')}
          description={t(
            'settings.desc.branch-status',
            "When a branch's finding state reads not scanned since."
          )}
        />
        {error ? (
          <ErrorState
            title={t('settings.branchStatus.loadTitle', 'the branch status settings')}
            error={error}
            onRetry={() => void mutate()}
          />
        ) : isLoading || !data ? (
          <Skeleton className="h-40 w-full rounded-xl" />
        ) : (
          <BranchStatusForm
            key={`${data.stale_after_days}:${resets}`}
            initial={data}
            formId={FORM_ID}
            canEdit={canEdit}
            onSaved={(s) => void mutate(s, false)}
            onStatusChange={onStatusChange}
          />
        )}
        {canEdit && data && (
          <SettingsSaveBar
            dirty={status.dirty}
            saving={status.submitting}
            form={FORM_ID}
            onDiscard={() => setResets((n) => n + 1)}
          />
        )}
      </PageStack>
    </Main>
  )
}
