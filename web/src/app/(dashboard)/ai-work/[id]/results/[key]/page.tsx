'use client'

import { Suspense } from 'react'
import { useParams } from 'next/navigation'
import { GroupPage } from '@/features/ai-checks'

export default function Page() {
  const { id, key } = useParams<{ id: string; key: string }>()
  return (
    <Suspense>
      <GroupPage key={key} id={id} groupKey={key} />
    </Suspense>
  )
}
