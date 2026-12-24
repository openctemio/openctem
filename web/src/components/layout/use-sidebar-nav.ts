'use client'

/** The menu of the app as this person sees it: the sidebar and the search share it. */
import { useMemo } from 'react'

import { sidebarData } from '@/config/sidebar-data'
import { useAIWorkShown } from '@/features/ai-checks/api/use-ai-usable'
import { useFilteredSidebarData } from '@/lib/permissions/use-filtered-sidebar'

export function useSidebarNav() {
  const nav = useFilteredSidebarData(sidebarData)
  const aiWork = useAIWorkShown()
  const { data } = nav
  const shown = useMemo(
    () =>
      aiWork
        ? data
        : {
            ...data,
            navGroups: data.navGroups.map((g) => ({
              ...g,
              items: g.items.filter((i) => !('url' in i && i.url === '/ai-work')),
            })),
          },
    [data, aiWork]
  )
  return { ...nav, data: shown }
}
