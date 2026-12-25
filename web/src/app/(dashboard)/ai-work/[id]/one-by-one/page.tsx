'use client'

import { Suspense } from 'react'
import { useParams } from 'next/navigation'
import { OneByOnePage } from '@/features/ai-checks'

export default function Page() {
  const { id } = useParams<{ id: string }>()
  return (
    <Suspense>
      <OneByOnePage key={id} id={id} />
    </Suspense>
  )
}
