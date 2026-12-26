'use client'

import { useParams } from 'next/navigation'
import { AICheckPage } from '@/features/ai-checks'

export default function Page() {
  const { id } = useParams<{ id: string }>()
  return <AICheckPage key={id} id={id} />
}
