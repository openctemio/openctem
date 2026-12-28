'use client'

import { Suspense } from 'react'
import { useParams } from 'next/navigation'
import { UnansweredPage } from '@/features/ai-checks'

export default function Page() {
  const { id } = useParams<{ id: string }>()
  return (
    <Suspense>
      <UnansweredPage key={id} id={id} />
    </Suspense>
  )
}
