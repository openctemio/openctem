'use client'

import { useParams } from 'next/navigation'
import { CampaignRouter } from '@/features/campaigns/components/campaign-router'

/** The one address of a campaign of either kind. */
export default function CampaignPage() {
  const { id } = useParams<{ id: string }>()
  return <CampaignRouter id={id} />
}
