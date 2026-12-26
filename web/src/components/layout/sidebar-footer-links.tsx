'use client'

import { useDocsHref } from '@/context/brand-provider'
import { useEffect, useState, type ReactNode } from 'react'
import { isTyping } from '@/hooks/use-create-chords'
import { usePathname } from 'next/navigation'
import { BookOpen, CircleHelp, ExternalLink, Info, Keyboard, Settings } from 'lucide-react'
import {
  SidebarFooter,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from '@/components/ui/sidebar'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Separator } from '@/components/ui/separator'
import { useTranslation } from '@/context/i18n-provider'
import { isSettingsShellPath } from '@/config/settings-nav'
import { SafeExternalLink } from '@/components/safe-external-link'
import { useHelpEntries } from '@/hooks/use-help-entries'
import { DOCS_URL } from '@/lib/docs-links'
import type { ShortcutShell } from '@/config/keyboard-shortcuts'
import { NAV_BUTTON_CLASS } from './nav-group'
import { SidebarViewSwitch } from './sidebar-nav-view'
import dynamic from 'next/dynamic'
import { useOpenedOnce } from '@/hooks/use-opened-once'
import { loadPart } from '@/lib/deployment-skew'

// Both dialogs open from the Help menu: their code loads on first open, not
// with every page (the shell is in every route's first-load JS).
const KeyboardShortcutsDialog = dynamic(
  () =>
    loadPart(() => import('./keyboard-shortcuts-dialog').then((m) => m.KeyboardShortcutsDialog)),
  { ssr: false }
)
const AboutDialog = dynamic(
  () => loadPart(() => import('./about-dialog').then((m) => m.AboutDialog)),
  {
    ssr: false,
  }
)

interface SidebarFooterLinksProps {
  /** Which shell this is: picks the shortcuts the Help dialog lists. */
  shell: ShortcutShell
  /** The tenant app's Settings link. The admin console has no tenant settings. */
  showSettings?: boolean
  /** Rows of the shell's own after Help (the admin console's sign-out). */
  children?: ReactNode
}

/**
 * The sidebar footer: rows pinned to the bottom, under the scrolling nav —
 * Settings (tenant app only) and Help — below a separator spaced like the
 * header's (16px either side). Shared by the app sidebar and the admin console
 * so the two shells stay alike. Rows are the nav's own SidebarMenuButton +
 * NAV_BUTTON_CLASS, so they have the same height, icon, hover/active states
 * and collapsed-rail tooltip as every other row.
 */
export function SidebarFooterLinks({
  shell,
  showSettings = false,
  children,
}: SidebarFooterLinksProps) {
  const { t } = useTranslation()
  const pathname = usePathname()
  const settingsActive = isSettingsShellPath(pathname)
  const settingsLabel = t('nav.item.organizationSettings', 'Organization settings')

  return (
    <SidebarFooter>
      <Separator orientation="horizontal" className="bg-sidebar-border" />
      <SidebarMenu>
        {showSettings && (
          <SidebarMenuItem>
            {/* On a phone, Settings shows the settings rail in the open drawer;
                elsewhere it is the link to the /settings overview. */}
            <SidebarViewSwitch
              view="settings"
              href="/settings"
              label={settingsLabel}
              icon={<Settings />}
              isActive={settingsActive}
              aria-current={pathname === '/settings' ? 'page' : undefined}
            />
          </SidebarMenuItem>
        )}
        <SidebarMenuItem>
          <HelpMenu shell={shell} />
        </SidebarMenuItem>
        {children}
      </SidebarMenu>
    </SidebarFooter>
  )
}

/** Help: documentation, keyboard shortcuts, the report entries (bug, feedback, security) and version. */
function HelpMenu({ shell }: { shell: ShortcutShell }) {
  const docsHref = useDocsHref()
  const reportEntries = useHelpEntries()
  const { t } = useTranslation()
  const { isMobile } = useSidebar()
  const [shortcutsOpen, setShortcutsOpen] = useState(false)
  const [aboutOpen, setAboutOpen] = useState(false)
  const shortcutsEverOpened = useOpenedOnce(shortcutsOpen)
  const aboutEverOpened = useOpenedOnce(aboutOpen)
  const label = t('help.menu', 'Help')
  // "?" opens the shortcut list from anywhere (never while typing in a field).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === '?' && !e.metaKey && !e.ctrlKey && !e.altKey && !isTyping(e.target)) {
        e.preventDefault()
        setShortcutsOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  const newTab = t('help.opensInNewTab', '(opens in a new tab)')

  return (
    <>
      {/* modal={false}: an item opens a dialog, and a modal menu would leave
          the page inert behind it (the same choice as the header user menu). */}
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={label} className={NAV_BUTTON_CLASS}>
            <CircleHelp />
            <span>{label}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>
        <DropdownMenuContent
          side={isMobile ? 'top' : 'right'}
          align="end"
          sideOffset={8}
          className="min-w-56"
        >
          <DropdownMenuItem asChild>
            <a href={docsHref(DOCS_URL)} target="_blank" rel="noopener noreferrer">
              <BookOpen />
              <span>{t('help.documentation', 'Documentation')}</span>
              <ExternalLink className="ms-auto size-3.5 text-muted-foreground" aria-hidden />
              <span className="sr-only">{newTab}</span>
            </a>
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setShortcutsOpen(true)}>
            <Keyboard />
            <span>{t('help.shortcuts', 'Keyboard shortcuts')}</span>
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          {reportEntries.map((entry) => (
            <DropdownMenuItem key={entry.id} asChild>
              <SafeExternalLink
                href={entry.href}
                urlOptions={{ allowRelative: false, allowMailto: entry.allowMailto }}
              >
                <entry.icon />
                <span>{entry.label}</span>
                <ExternalLink className="ms-auto size-3.5 text-muted-foreground" aria-hidden />
                <span className="sr-only">{newTab}</span>
              </SafeExternalLink>
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => setAboutOpen(true)}>
            <Info />
            <span>{t('help.about', 'About {product}')}</span>
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {shortcutsEverOpened && (
        <KeyboardShortcutsDialog
          open={shortcutsOpen}
          onOpenChange={setShortcutsOpen}
          shell={shell}
        />
      )}
      {aboutEverOpened && (
        <AboutDialog open={aboutOpen} onOpenChange={setAboutOpen} shell={shell} />
      )}
    </>
  )
}
