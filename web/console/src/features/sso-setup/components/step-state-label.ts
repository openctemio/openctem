'use client'

import { useCallback } from 'react'
import { useTranslation } from '@/context/i18n-provider'
import type { GuidedStepState } from '@/features/shared/components/guided-step'

/** The words of a setup step's state: "Done", "Waiting for an owner's approval", or none. */
export function useStepStateLabel() {
  const { t } = useTranslation()
  return useCallback(
    (state: GuidedStepState): string | undefined => {
      if (state === 'done') return t('admin.ssoSetup.state.done', 'Done')
      if (state === 'waiting')
        return t('admin.ssoSetup.state.waiting', "Waiting for an owner's approval")
      return undefined
    },
    [t]
  )
}
