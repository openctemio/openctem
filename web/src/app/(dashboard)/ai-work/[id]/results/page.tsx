'use client'

import { Suspense } from 'react'
import { useParams } from 'next/navigation'
import { ResultsPage } from '@/features/ai-checks'

export default function Page() {
  const { id } = useParams<{ id: string }>()
  return (
    <Suspense>
      <ResultsPage key={id} id={id} />
    </Suspense>
  )
}
