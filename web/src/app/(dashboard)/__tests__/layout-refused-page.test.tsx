import { describe, expect, it, vi } from 'vitest'
import type { ReactNode } from 'react'
import { render, screen } from '@testing-library/react'

const { Pass, None } = vi.hoisted(() => ({
  Pass: ({ children }: { children?: ReactNode }) => children,
  None: () => null,
}))

vi.mock('next/headers', () => ({ cookies: async () => ({ get: () => undefined }) }))
vi.mock('@/context/layout-provider', () => ({ LayoutProvider: Pass }))
vi.mock('@/context/search-provider', () => ({ SearchProvider: Pass }))
vi.mock('@/components/ui/sidebar', () => ({ SidebarInset: Pass, SidebarProvider: Pass }))
vi.mock('@/components/layout', () => ({
  DashboardHeader: () => <header>top bar</header>,
  DashboardProviders: Pass,
  AppSidebar: None,
  TenantGate: Pass,
  MainRegion: Pass,
}))
vi.mock('@/components/skip-to-main', () => ({ SkipToMain: None }))
// The guard refuses the page: it renders its notice instead of its children.
vi.mock('@/components/route-guard', () => ({ RouteGuard: () => <main>refused</main> }))
vi.mock('@/components/layout/org-link-gate', () => ({ OrgLinkGate: Pass }))
vi.mock('@/components/step-up-dialog-lazy', () => ({ LazyStepUpDialogHost: None }))
vi.mock('@/components/layout/settings-anchor-highlighter', () => ({
  SettingsAnchorHighlighter: None,
}))
vi.mock('@/features/command-palette/recent-pages-recorder', () => ({ RecentPagesRecorder: None }))
vi.mock('@/features/announcements/components/platform-announcement-banner', () => ({
  PlatformAnnouncementBanner: None,
}))
vi.mock('@/features/support-access/components/support-access-banner', () => ({
  SupportAccessBanner: None,
}))
vi.mock('@/components/layout/lazy-shell-branches', () => ({
  LazyFeedFreshnessBanner: None,
  LazyPendingLinkPrompt: None,
}))
vi.mock('@/features/assistant/components/assistant-corner', () => ({ AssistantCorner: None }))
vi.mock('@/components/layout/shell-banner-slot', () => ({ ShellBannerSlot: Pass }))
vi.mock('@/features/account/components/ownership-invitation-banner', () => ({
  OwnershipInvitationBanner: None,
}))
vi.mock('@/features/work-email/components/work-email-banner', () => ({ WorkEmailBanner: None }))
vi.mock('@/features/account/components/admin-promotion-banner', () => ({
  AdminPromotionBanner: None,
}))

import SiteLayout from '../layout'

describe('a page the person may not open', () => {
  it('keeps the top bar: the menu, search and the account stay in reach', async () => {
    render(await SiteLayout({ children: <p>page</p> }))
    expect(screen.getByText('refused')).toBeInTheDocument()
    expect(screen.queryByText('page')).toBeNull()
    expect(screen.getByText('top bar')).toBeInTheDocument()
  })
})
