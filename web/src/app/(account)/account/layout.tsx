'use client'

import { usePathname } from 'next/navigation'

import Link from '@/components/link'
import { PageHeader, PageStack } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { activeAccountItem } from '@/config/account-nav'

/**
 * Account pages: the header is the open page's title from
 * src/config/account-nav.ts, with no description under it (the rows say what
 * they are). The column's width is the shell's (docs/specs/account-area.md, R2).
 */
export default function AccountPagesLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname()
  const { t } = useTranslation()
  const item = activeAccountItem(pathname)

  return (
    <PageStack>
      <PageHeader
        title={
          item
            ? t(`account.area.nav.${item.id}`, item.title)
            : t('account.area.title', 'Your account')
        }
      />
      <div data-slot="settings-column" className="flex min-w-0 flex-col gap-section">
        {children}
        <p className="text-dense text-muted-foreground" data-testid="account-membership-link">
          {t(
            'account.area.membershipNote',
            'Notifications, activity and connected applications belong to an organization:'
          )}{' '}
          <Link href="/settings/me" className="text-primary underline-offset-4 hover:underline">
            {t('account.area.membershipLink', 'Settings, Your membership')}
          </Link>
        </p>
      </div>
    </PageStack>
  )
}
