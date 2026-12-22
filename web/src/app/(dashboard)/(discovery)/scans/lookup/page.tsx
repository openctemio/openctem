'use client'

import { Main } from '@/components/layout'
import { PageStack } from '@/features/shared'
import { ScansPageHeader, ScansSectionTabs } from '@/features/scans/components/scans-section-tabs'
import { TrafficLookup } from '@/features/scans/components/traffic-lookup'

/** Scans > Was this us?: which scan sent the traffic somebody asks about. */
export default function ScanTrafficLookupPage() {
  return (
    <Main>
      <PageStack>
        <ScansPageHeader />
        <ScansSectionTabs />
        <TrafficLookup />
      </PageStack>
    </Main>
  )
}
