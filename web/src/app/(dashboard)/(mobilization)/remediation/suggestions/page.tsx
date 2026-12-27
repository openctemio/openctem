'use client'

import { HubPage } from '@/features/remediation-hub/components/hub-page'
import { SuggestionsInbox } from '@/features/remediation-hub/components/suggestions-inbox'

export default function RemediationSuggestionsPage() {
  return (
    <HubPage>
      <SuggestionsInbox />
    </HubPage>
  )
}
