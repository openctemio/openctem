'use client'

import { useParams } from 'next/navigation'
import { TicketingConnectionPage } from '@/features/integrations/components/ticketing-connection-page'

/** Whether one ticketing connection works (server/docs/specs/ticketing-connection-page.md). */
export default function Page() {
  const { id } = useParams<{ id: string }>()
  return <TicketingConnectionPage key={id} id={id} />
}
