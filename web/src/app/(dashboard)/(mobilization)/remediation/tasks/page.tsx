'use client'

import { Suspense } from 'react'
import { HubPage } from '@/features/remediation-hub/components/hub-page'
import { TasksView } from '@/features/remediation-hub/components/tasks-view'

export default function RemediationTasksPage() {
  return (
    <HubPage>
      <Suspense>
        <TasksView />
      </Suspense>
    </HubPage>
  )
}
