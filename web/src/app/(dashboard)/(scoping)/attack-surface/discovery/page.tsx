'use client'

/**
 * Attack surface > Discovery: the coverage work by stage, with Run per
 * stage, Run all and Abort all, and the networks (AS numbers, organization
 * names) discovery looks up, for members who may read scope. The old
 * Scope > Networks tab redirects here.
 */

import { Main } from '@/components/layout'
import { EASMDiscovery } from '@/features/attack-surface'
import { EASMNetworkSeedsPanel } from '@/features/attack-surface/components/easm-network-seeds'
import { Permission, useHasPermission } from '@/lib/permissions'

export default function AttackSurfaceDiscoveryPage() {
  const canReadScope = useHasPermission(Permission.ScopeRead)
  return (
    <Main>
      <EASMDiscovery
        after={
          canReadScope ? (
            // The panel's own toolbar titles it ("Your networks").
            <div id="networks" className="scroll-mt-20">
              <EASMNetworkSeedsPanel />
            </div>
          ) : null
        }
      />
    </Main>
  )
}
