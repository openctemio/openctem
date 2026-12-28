'use client'

/**
 * Attack paths. Without a target: the assets the internet can reach, most
 * urgent first. With one (`?target=ID`, also the address of old links): every
 * path to that asset, as a graph or a list.
 */

import dynamic from 'next/dynamic'
import { useSearchParams } from 'next/navigation'
import { Main } from '@/components/layout'
import { Skeleton } from '@/components/ui/skeleton'
import { AttackPathsList } from '@/features/attack-surface/components/attack-paths-list'
import { PageStack } from '@/features/shared'
import { loadPart } from '@/lib/deployment-skew'

// The graph library is only for the paths of one asset: the list, which every
// visit starts with, does not download it.
const AttackPathAssetView = dynamic(
  () =>
    loadPart(() =>
      import('@/features/attack-surface/components/attack-path-asset-view').then(
        (m) => m.AttackPathAssetView
      )
    ),
  {
    ssr: false,
    loading: () => (
      <Main>
        <PageStack>
          <Skeleton className="h-8 w-64" />
          <Skeleton className="h-96 w-full" />
        </PageStack>
      </Main>
    ),
  }
)

export default function AttackPathsPage() {
  const target = useSearchParams().get('target')
  return target ? <AttackPathAssetView targetId={target} /> : <AttackPathsList />
}
