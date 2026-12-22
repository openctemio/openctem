'use client'

import Link from '@/components/link'
import { usePathname } from 'next/navigation'

import { useTranslation } from '@/context/i18n-provider'
import { ACCOUNT_NAV, activeAccountItem } from '@/config/account-nav'
import { initials } from '@/lib/initials'
import { cn } from '@/lib/utils'

import { useProfile } from '../api/use-profile'
import { useTwoFactorStatus } from '../api/use-security'
import { AccountSignOut } from './account-sign-out'

/**
 * The account area's rail from 768 px: who the account is, the four pages and
 * Sign out. Security carries a dot, with a text for screen readers, while
 * two-factor authentication is off (docs/specs/account-area.md, R2, R4).
 */
export function AccountRail({
  name,
  email,
  securityAttention = false,
  className,
}: {
  name?: string
  email?: string
  securityAttention?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const active = activeAccountItem(pathname)?.id
  return (
    <aside data-slot="account-rail" className={cn('flex w-56 shrink-0 flex-col gap-4', className)}>
      <div className="flex min-w-0 items-center gap-3">
        <span
          aria-hidden
          className="flex size-10 shrink-0 items-center justify-center rounded-full bg-muted text-sm font-medium"
        >
          {initials(name || email)}
        </span>
        <div className="min-w-0">
          {name && name !== email && <div className="truncate text-body font-medium">{name}</div>}
          {email && <div className="truncate text-cap text-muted-foreground">{email}</div>}
        </div>
      </div>
      <nav
        aria-label={t('account.area.navLabel', 'Your account')}
        className="flex flex-col gap-0.5"
      >
        {ACCOUNT_NAV.map((item) => {
          const Icon = item.icon
          const flagged = item.id === 'security' && securityAttention
          return (
            <Link
              key={item.id}
              href={item.url}
              aria-current={active === item.id ? 'page' : undefined}
              className={cn(
                'flex items-center gap-2.5 rounded-md px-2.5 py-1.5 text-sm transition-colors focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none',
                active === item.id
                  ? 'bg-muted font-medium text-foreground'
                  : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground'
              )}
            >
              <Icon aria-hidden className="size-4 shrink-0" />
              <span className="min-w-0 flex-1 truncate">
                {t(`account.area.nav.${item.id}`, item.title)}
              </span>
              {flagged && (
                <>
                  <span aria-hidden className="size-2 shrink-0 rounded-full bg-warning" />
                  <span className="sr-only">
                    {t('account.area.securityAttention', 'Two-factor authentication is off')}
                  </span>
                </>
              )}
            </Link>
          )
        })}
      </nav>
      <div className="border-t border-border-subtle pt-3">
        <AccountSignOut className="w-full justify-start" />
      </div>
    </aside>
  )
}

/** The rail with the signed-in person's own data. */
export function ConnectedAccountRail({ className }: { className?: string }) {
  const { profile } = useProfile()
  const { status } = useTwoFactorStatus()
  return (
    <AccountRail
      className={className}
      name={profile?.name}
      email={profile?.email}
      securityAttention={!!status && status.supported && !status.enabled}
    />
  )
}
