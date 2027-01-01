'use client'

import Link from '@/components/link'
import { ArrowLeft, EllipsisVertical, LogOut } from 'lucide-react'
import { useState } from 'react'

import { BrandMark, usesBuiltInLogo } from '@/components/brand-logo'
import { LogoFull } from '@/assets/logo'
import { MainRegion, PAGE_GUTTER } from '@/components/layout'
import { Button } from '@/components/ui/button'
import { SkipToMain } from '@/components/skip-to-main'
import { StepUpDialogHost } from '@/components/step-up-dialog'
import { ThemeMenuItems, ThemeSwitch } from '@/components/theme-switch'
import {
  HEADER_ICON_BUTTON,
  HEADER_MENU,
  PHONE_BAR_MENU,
} from '@/components/layout/header-controls'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useBrand } from '@/context/brand-provider'
import { useTranslation } from '@/context/i18n-provider'
import { AccountSpaceProvider } from '@/context/account-space-provider'
import { cn } from '@/lib/utils'
import { ACCOUNT_HOME_PATH } from '@/lib/middleware/config'
import { ACCOUNT_NAV } from '@/config/account-nav'
import { SectionTabs, type SectionTab } from '@/features/shared/components/section-tabs'

import { AccountSignOutConfirm } from './account-sign-out'
import { ConnectedAccountRail } from './account-rail'
import { useSecurityAttention } from '../api/use-security-attention'
import { OwnershipInvitationBanner } from './ownership-invitation-banner'
import { AdminPromotionBanner } from './admin-promotion-banner'

/** The account pages as page tabs (labels from `account.area.nav.<id>`). */
const accountTabs: readonly SectionTab[] = ACCOUNT_NAV.map((item) => ({
  label: item.title,
  labelKey: `account.area.nav.${item.id}`,
  href: item.url,
}))
const SECURITY_URL = ACCOUNT_NAV.find((item) => item.id === 'security')?.url ?? '/account/security'

/**
 * The shell of the account area, for anyone signed in (api RFC-141): the
 * brand, the account pages, a way back to the open organization, theme and
 * sign out. No tenant sidebar, no organization switcher, no search: every one
 * of them reads organization data, which the account area never shows.
 */
export function AccountShell({
  children,
  sessionReady = true,
  organizationName,
}: {
  children: React.ReactNode
  /**
   * The organization open in this browser, if any: the header offers a way
   * back to it. Undefined when none is open; '' when its name is unknown.
   */
  organizationName?: string
  /**
   * The account-only session exists. False on /welcome while it holds only a
   * refresh token: the hub starts the session and reloads, so nothing else
   * reads the API before that.
   */
  sessionReady?: boolean
}) {
  const { t } = useTranslation()
  const brand = useBrand()
  const securityAttention = useSecurityAttention()

  return (
    <AccountSpaceProvider>
      {/* The screen is the frame: the header stays, and the page scrolls in
          main#content (the one scroller, as in the app shell), never the
          document. */}
      {/* The page root and the width container: the header row, the
          invitation banner and the page share the form column (globals.css,
          "Page widths"). */}
      <div
        data-page-root=""
        className="@container/content flex h-svh flex-col overflow-hidden bg-background"
      >
        <SkipToMain />
        {/* The brand and the way back; below 768px also the menu (theme, sign
            out) and a second row with the four pages. */}
        <header className={cn('shrink-0 border-b bg-background', PAGE_GUTTER)}>
          <div
            data-page-width="form"
            className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2 md:py-3"
          >
            <Link
              href={organizationName === undefined ? ACCOUNT_HOME_PATH : '/account'}
              aria-label={t('account.area.brandHome', '{brand} home', { brand: brand.name })}
              className="flex shrink-0 items-center gap-2 rounded-md focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
            >
              {usesBuiltInLogo(brand) ? (
                <LogoFull className="h-[22px] w-auto shrink-0" />
              ) : (
                <>
                  <BrandMark size={28} className="size-7 shrink-0" />
                  <span className="leading-none font-semibold tracking-tight text-body">
                    {brand.shortName}
                  </span>
                </>
              )}
            </Link>
            <div className="ms-auto flex min-w-0 items-center gap-2">
              {organizationName !== undefined && <BackToOrganization name={organizationName} />}
              {/* The theme switch stays mounted for the browser's theme colour;
                  from 768px the rail carries sign out and Preferences the theme. */}
              <ThemeSwitch className="hidden" />
              <AccountMenu />
            </div>
          </div>
          {/* Below 768px the four pages are the shared page tabs: one swipe
              row. Its underline sits on the header's own rule. */}
          <SectionTabs
            label={t('account.area.navLabel', 'Your account')}
            className="-mb-px md:hidden"
            tabs={accountTabs}
            marks={
              securityAttention
                ? {
                    [SECURITY_URL]: t(
                      'account.area.securityAttention',
                      'Two-factor authentication is off'
                    ),
                  }
                : undefined
            }
          />
        </header>
        <MainRegion className="min-h-0 w-full flex-1 overflow-y-auto">
          <div className={cn('py-6', PAGE_GUTTER)}>
            <div className="mx-auto flex max-w-[60rem] items-start gap-10">
              {sessionReady && <ConnectedAccountRail className="sticky top-0 max-md:hidden" />}
              <div data-slot="account-column" className="min-w-0 max-w-[41rem] flex-1">
                <div data-slot="page-notice-frame">
                  <OwnershipInvitationBanner className="mb-4" enabled={sessionReady} />
                  <AdminPromotionBanner className="mb-4" enabled={sessionReady} />
                </div>
                {children}
              </div>
            </div>
          </div>
        </MainRegion>
        {/* Re-authentication prompt for sensitive actions (STEP_UP_REQUIRED). */}
        <StepUpDialogHost />
      </div>
    </AccountSpaceProvider>
  )
}

/**
 * The way back to the open organization (another layout: it mounts its own
 * providers and reads its data afresh). On a phone it shows the name only,
 * beside the arrow; its accessible name always says "Back to".
 */
function BackToOrganization({ name }: { name: string }) {
  const { t } = useTranslation()
  const label = name
    ? t('account.area.backTo', 'Back to {name}', { name })
    : t('account.area.backToOrganization', 'Back to your organization')
  return (
    <Button asChild variant="outline" className="min-w-0">
      <Link href="/" aria-label={label} title={label}>
        <ArrowLeft aria-hidden />
        <span className="max-w-[10ch] truncate sm:hidden">
          {name || t('account.area.back', 'Back')}
        </span>
        <span className="max-w-[32ch] truncate max-sm:hidden">{label}</span>
      </Link>
    </Button>
  )
}

/** The phone header's menu: theme and sign out, which have no room in the row. */
function AccountMenu() {
  const { t } = useTranslation()
  const [signOut, setSignOut] = useState(false)
  return (
    <>
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon"
            className={cn(HEADER_ICON_BUTTON, 'md:hidden')}
            aria-label={t('account.area.menu', 'Theme and sign out')}
            title={t('account.area.menu', 'Theme and sign out')}
          >
            <EllipsisVertical aria-hidden />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent className={cn(HEADER_MENU, PHONE_BAR_MENU)}>
          <DropdownMenuLabel>{t('nav.header.theme', 'Theme')}</DropdownMenuLabel>
          <ThemeMenuItems />
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => setSignOut(true)}>
            <LogOut aria-hidden />
            {t('auth.welcome.signOut', 'Sign out')}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <AccountSignOutConfirm open={signOut} onOpenChange={setSignOut} />
    </>
  )
}
