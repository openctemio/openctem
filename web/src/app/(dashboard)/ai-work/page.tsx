'use client'

import { Suspense } from 'react'
import { AIWorkListPage } from '@/features/ai-checks'

export default function Page() {
  return (
    <Suspense>
      <AIWorkListPage />
    </Suspense>
  )
}
