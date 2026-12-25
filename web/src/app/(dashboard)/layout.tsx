import { cookies } from 'next/headers'
import { cn } from '@/lib/utils'
import { LayoutProvider } from '@/context/layout-provider'
import { SearchProvider } from '@/context/search-provider'
import { SidebarInset, SidebarProvider } from '@/components/ui/sidebar'
import {
  DashboardHeader,
  DashboardProviders,
  AppSidebar,
  TenantGate,
  MainRegion,
} from '@/components/layout'
import { SkipToMain } from '@/components/skip-to-main'
import { RouteGuard } from '@/components/route-guard'
import { OrgLinkGate } from '@/components/layout/org-link-gate'
import { LazyStepUpDialogHost } from '@/components/step-up-dialog-lazy'
import { SettingsAnchorHighlighter } from '@/components/layout/settings-anchor-highlighter'
import { RecentPagesRecorder } from '@/features/command-palette/recent-pages-recorder'
import { PlatformAnnouncementBanner } from '@/features/announcements/components/platform-announcement-banner'
import { SupportAccessBanner } from '@/features/support-access/components/support-access-banner'
import {
  LazyFeedFreshnessBanner,
  LazyPendingLinkPrompt,
} from '@/components/layout/lazy-shell-branches'
import { AssistantCorner } from '@/features/assistant/components/assistant-corner'
import { AssistantProvider } from '@/features/assistant/components/assistant-provider'
import { ShellBannerSlot } from '@/components/layout/shell-banner-slot'
import { pendingLinkCookieName } from '@/features/auth/lib/oauth-cookies'
import { OwnershipInvitationBanner } from '@/features/account/components/ownership-invitation-banner'
import { WorkEmailBanner } from '@/features/work-email/components/work-email-banner'
import { AdminPromotionBanner } from '@/features/account/components/admin-promotion-banner'

type SiteLayoutProps = {
  children?: React.ReactNode
}

export default async function SiteLayout({ children }: SiteLayoutProps) {
  // Read sidebar state from cookie on server side
  const cookieStore = await cookies()
  const sidebarState = cookieStore.get('sidebar_state')?.value
  const defaultOpen = sidebarState !== 'false'
  // A refused social sign-in left a pending link: ask to confirm it.
  const hasPendingLink = !!cookieStore.get(pendingLinkCookieName())?.value
  return (
    <DashboardProviders>
      {/* Around the search: the command menu offers the assistant too. */}
      <AssistantProvider>
        <SearchProvider>
          <LayoutProvider>
            {/* TenantGate checks if user has tenants */}
            {/* If no tenants: shows Create Team page without sidebar */}
            {/* If has tenants: shows normal dashboard layout */}
            <TenantGate>
              <SidebarProvider defaultOpen={defaultOpen}>
                <SkipToMain />
                <AppSidebar />
                {/* The page root: the shell's notices follow the width the page
                  declares (globals.css, "Page widths"). */}
                <SidebarInset
                  data-page-root=""
                  className={cn(
                    // Set content container, so we can use container queries
                    '@container/content',

                    // If layout is fixed, set the height
                    // to 100svh to prevent overflow
                    'has-[[data-layout=fixed]]:h-svh'
                  )}
                >
                  {/* RouteGuard checks if user has permission to access current route */}
                  {/* Shows "Access Denied" page if user doesn't have required permission */}
                  {/* A link naming another organization of the person
                    (?org=, src/lib/org-link.ts) switches to it first. */}
                  <OrgLinkGate>
                    <RouteGuard>
                      {/* Global header that handles per-route visibility */}
                      <DashboardHeader />
                      {/*
                    `flex flex-1 flex-col` propagates the flex context
                    from SidebarInset (which is `flex flex-col flex-1`)
                    down into the page. Without this, any page that uses
                    <Main fixed> (full-viewport builders: scan workflow editor,
                    automation builder, dashboards with side panels) has no
                    flex parent to grow into → `flex-grow` collapses →
                    canvas renders at content height and scrolls mid-page.
                    The overflow-hidden scope is gated by data-layout=fixed
                    so "normal" pages still scroll naturally at the body.
                  */}
                      {/* The page's one `main` landmark: a page's own <Main> inside
                      it renders as a plain container. */}
                      <MainRegion className="min-h-0 flex-1 overflow-y-auto overscroll-contain has-[[data-layout=fixed]]:flex has-[[data-layout=fixed]]:flex-col has-[[data-layout=fixed]]:overflow-hidden">
                        {/* The shell's notices scroll with the page: each takes its own
                        room above the page and goes away as the page scrolls, so no
                        page content ever slides under a notice that stays put. */}
                        <ShellBannerSlot>
                          {/* The platform operator's notices (maintenance, warnings). */}
                          <PlatformAnnouncementBanner />
                          {/* Platform support can read this organization's data now (RFC-063). */}
                          <SupportAccessBanner />
                          {/* An organization created for this account waits for it to accept ownership. */}
                          <OwnershipInvitationBanner className="mt-2" />
                          <AdminPromotionBanner className="mt-2" />
                          {/* Personal e-mail is off after an upgrade: an administrator decides. */}
                          <WorkEmailBanner className="mt-2" />
                        </ShellBannerSlot>
                        {children}
                        {/* The platform's vulnerability data is out of date: every user is
                        told. A notice after the page content (room added at the end), so
                        its late arrival moves nothing above it (feed-freshness-banner.tsx). */}
                        <LazyFeedFreshnessBanner />
                      </MainRegion>
                    </RouteGuard>
                  </OrgLinkGate>
                </SidebarInset>
                {/* Above the page, under its dialogs and drawers. */}
                <AssistantCorner />
              </SidebarProvider>
            </TenantGate>
            {/* Re-authentication prompt for sensitive actions (STEP_UP_REQUIRED). */}
            <LazyStepUpDialogHost />
            {hasPendingLink && <LazyPendingLinkPrompt />}
            <SettingsAnchorHighlighter />
            {/* Pages opened, for the command palette's Recent group. */}
            <RecentPagesRecorder />
          </LayoutProvider>
        </SearchProvider>
      </AssistantProvider>
    </DashboardProviders>
  )
}
