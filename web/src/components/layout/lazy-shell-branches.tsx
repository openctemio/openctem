'use client'

import dynamic from 'next/dynamic'
import { loadPart } from '@/lib/deployment-skew'

// A branch of the dashboard layout that most sessions never render: the
// confirm-a-social-link prompt (only after a refused sign-in). A next/dynamic
// call in the server layout is still preloaded with it, so the loading happens
// here, in a client module: the code downloads when the branch first renders,
// not with every dashboard route.

export const LazyPendingLinkPrompt = dynamic(
  () =>
    loadPart(() =>
      import('@/features/account/components/pending-link-prompt').then((m) => m.PendingLinkPrompt)
    ),
  { ssr: false }
)

// The feed-freshness banner: it renders nothing until the data is known to be
// stale, and it formats dates (date-fns), which the shell must not download
// with every route (shell-static-imports.test.ts).
export const LazyFeedFreshnessBanner = dynamic(
  () =>
    loadPart(() =>
      import('@/features/threat-intel/components/feed-freshness-banner').then(
        (m) => m.FeedFreshnessBanner
      )
    ),
  { ssr: false }
)

// The organization's settings bring the permission map along, and the time
// zone may arrive after the page has painted.
export const LazyOrgTimeZoneSync = dynamic(
  () => loadPart(() => import('./org-time-zone-sync').then((m) => m.OrgTimeZoneSync)),
  { ssr: false }
)
