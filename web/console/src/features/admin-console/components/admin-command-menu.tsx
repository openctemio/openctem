'use client'

import React from 'react'
import { useRouter } from 'next/navigation'
import useSWR from 'swr'
import { Building2, Laptop, Moon, Sun, User } from 'lucide-react'
import { useTheme } from 'next-themes'
import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from '@/components/ui/command'
import { useSearch } from '@/context/search-provider'
import { useTranslation } from '@/context/i18n-provider'
import { useSearchQuery } from '@/hooks/use-search-query'
import { SETTINGS_ANCHOR_EVENT } from '@/config/settings-search'
import { adminFetcher } from '@console/lib/admin-api/client'
import { consoleFilter, consoleSearchGroups } from '../lib/console-search'
import { useAdmin } from './admin-console-shell'
import { adminHas } from '../types'
import { PLATFORM_USER_SEARCH_MIN } from '../api/use-platform-users'
import type { AdminOrganizationList, PlatformUserList } from '../types'

/** Searches shorter than this do not query organizations. */
export const ORG_SEARCH_MIN = 2
const ORG_SEARCH_LIMIT = 8

/**
 * The console's command palette (Cmd/Ctrl+K): every console page the
 * administrator's role can open, settings and actions on them once something
 * is typed, organizations by name or slug (searched on the server, so any of
 * thousands is one query away), and the theme.
 */
export function AdminCommandMenu() {
  const router = useRouter()
  const { setTheme } = useTheme()
  const { open, setOpen } = useSearch()
  const { t } = useTranslation()
  const admin = useAdmin()
  const [query, setQuery] = React.useState('')
  const q = useSearchQuery(query).term

  const orgPath =
    open && q.length >= ORG_SEARCH_MIN
      ? `/tenants?${new URLSearchParams({ search: q, page: '1', per_page: String(ORG_SEARCH_LIMIT) })}`
      : null
  const orgs = useSWR<AdminOrganizationList>(orgPath, adminFetcher, { keepPreviousData: true })
  // Accounts across organizations (Console > Users); the API needs 3+ characters.
  // Read-only administrators may not search people (the API refuses it).
  const userPath =
    open && q.length >= PLATFORM_USER_SEARCH_MIN && admin && adminHas(admin, 'platform.users.read')
      ? `/platform-users?${new URLSearchParams({ q, page: '1', per_page: String(ORG_SEARCH_LIMIT) })}`
      : null
  const users = useSWR<PlatformUserList>(userPath, adminFetcher, { keepPreviousData: true })

  const run = React.useCallback(
    (fn: () => unknown) => {
      setOpen(false)
      setQuery('')
      fn()
    },
    [setOpen]
  )

  const { sections, fields, actions } = consoleSearchGroups(admin, t)
  // An in-app link to a part of the page already open changes no route: tell
  // the page to scroll to it once the URL is set.
  const go = (href: string) =>
    run(() => {
      router.push(href)
      if (href.includes('#')) {
        window.setTimeout(() => window.dispatchEvent(new Event(SETTINGS_ANCHOR_EVENT)), 100)
      }
    })
  const typedGroups = query.trim()
    ? [
        { heading: t('admin.search.actions', 'Actions'), entries: actions },
        { heading: t('admin.search.fields', 'Settings'), entries: fields },
      ].filter((g) => g.entries.length > 0)
    : []
  const orgResults = orgPath ? (orgs.data?.data ?? []) : []
  const userResults = userPath ? (users.data?.data ?? []) : []

  return (
    <CommandDialog
      modal
      open={open}
      onOpenChange={setOpen}
      filter={consoleFilter}
      title={t('admin.palette.title', 'Search the console')}
      description={t('admin.palette.description', 'Go to a console page or an organization')}
    >
      <CommandInput
        placeholder={t('admin.palette.placeholder', 'Search pages, organizations and accounts...')}
        value={query}
        onValueChange={setQuery}
      />
      <CommandList>
        <CommandEmpty>
          {orgs.isLoading && orgPath
            ? t('admin.palette.searching', 'Searching...')
            : t('admin.palette.empty', 'No results found.')}
        </CommandEmpty>
        {orgResults.length > 0 && (
          <CommandGroup heading={t('admin.nav.organizations', 'Organizations')}>
            {orgResults.map((org) => (
              <CommandItem
                key={org.id}
                // The server already matched name or slug; both are in the
                // value so the client filter keeps the row.
                value={`${org.name} ${org.slug} ${org.id}`}
                keywords={[q]}
                onSelect={() => run(() => router.push(`/organizations/${org.id}`))}
              >
                <Building2 className="text-muted-foreground" />
                <span className="truncate">{org.name}</span>
                <span className="ms-auto truncate text-cap text-muted-foreground">{org.slug}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        {userResults.length > 0 && (
          <CommandGroup heading={t('admin.palette.accounts', 'Accounts')}>
            {userResults.map((u) => (
              <CommandItem
                key={u.id}
                value={`${u.email} ${u.id}`}
                keywords={[q]}
                onSelect={() => run(() => router.push(`/users/${u.id}`))}
              >
                <User className="text-muted-foreground" />
                <span className="truncate">{u.email}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        )}
        {sections.map(({ section, items }, i) => (
          <CommandGroup
            key={section.title ?? `top-${i}`}
            heading={
              !section.i18nKey
                ? t('admin.palette.pages', 'Pages')
                : section.rail === 'settings'
                  ? t('admin.nav.settings.heading', 'Settings › {section}', {
                      section: t(section.i18nKey, section.title),
                    })
                  : t(section.i18nKey, section.title)
            }
          >
            {items.map((item) => (
              <CommandItem
                key={item.href}
                value={item.label}
                keywords={item.keywords}
                onSelect={() => go(item.href)}
              >
                <item.icon aria-hidden />
                <span className="truncate">{item.label}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        ))}
        {typedGroups.map((group) => (
          <CommandGroup key={group.heading} heading={group.heading}>
            {group.entries.map((entry) => (
              <CommandItem
                key={entry.href}
                value={entry.label}
                keywords={entry.keywords}
                onSelect={() => go(entry.href)}
              >
                <entry.icon aria-hidden />
                <span className="truncate">{entry.label}</span>
              </CommandItem>
            ))}
          </CommandGroup>
        ))}
        <CommandSeparator />
        <CommandGroup heading={t('admin.palette.theme', 'Theme')}>
          <CommandItem value="Light theme" onSelect={() => run(() => setTheme('light'))}>
            <Sun /> <span>{t('admin.palette.light', 'Light')}</span>
          </CommandItem>
          <CommandItem value="Dark theme" onSelect={() => run(() => setTheme('dark'))}>
            <Moon className="scale-90" />
            <span>{t('admin.palette.dark', 'Dark')}</span>
          </CommandItem>
          <CommandItem value="System theme" onSelect={() => run(() => setTheme('system'))}>
            <Laptop />
            <span>{t('admin.palette.system', 'System')}</span>
          </CommandItem>
        </CommandGroup>
      </CommandList>
    </CommandDialog>
  )
}
