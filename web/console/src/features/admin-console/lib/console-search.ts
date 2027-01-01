/**
 * What the console's command palette finds (Cmd/Ctrl+K): the menu's pages, a
 * few settings on them and a short list of actions. The words of each entry
 * are in the catalogs (`<key>.words`), so both languages find the same places.
 * An action only opens a page or its form; it never changes anything.
 */
import {
  Building2,
  DatabaseBackup,
  KeyRound,
  Server,
  SlidersHorizontal,
  type LucideIcon,
} from 'lucide-react'
import { commandFilter } from '@/lib/command-filter'
import { foldDiacritics } from '@/lib/utils'
import { adminMayHave, type AdminIdentity } from '../types'
import { visibleAdminNav } from './admin-nav-visibility'

type Translate = (key: string, fallback?: string) => string

export interface ConsoleSearchEntry {
  href: string
  label: string
  keywords: string[]
  icon: LucideIcon
}

interface Target {
  key: string
  title: string
  href: string
  /** The menu row that owns the page: without the row there is no entry. */
  page: string
  icon: LucideIcon
  permission?: string
}

const field = (key: string, title: string, page: string, anchor: string): Target => ({
  key: `admin.search.field.${key}`,
  title,
  href: `${page}#${anchor}`,
  page,
  icon: SlidersHorizontal,
})

/** Settings found by their own name; each opens its page at its anchor. */
const FIELDS: Target[] = [
  field('smtpServer', 'SMTP server', '/system/email', 'platform-email'),
  field('mailRelay', 'Organization mail relay', '/system/email', 'organization-mail-servers'),
  field('diskSpace', 'Disk space', '/health', 'storage'),
  field('backup', 'Backup', '/health', 'backup'),
  field('captchaKeys', 'CAPTCHA keys', '/system/captcha', 'captcha-keys'),
  field('securityTxt', 'security.txt', '/system/legal', 'legal-security'),
]

export const CONSOLE_ACTIONS: Target[] = [
  {
    key: 'admin.search.action.createOrganization',
    title: 'Create organization',
    href: '/organizations?new=1',
    page: '/organizations',
    icon: Building2,
    permission: 'platform.tenants.create',
  },
  {
    key: 'admin.search.action.addSensor',
    title: 'Add sensor',
    href: '/sensors?add=1',
    page: '/sensors',
    icon: Server,
    permission: 'platform.sensors.manage',
  },
  {
    key: 'admin.search.action.backupCommand',
    title: 'Show backup command',
    href: '/health?backup=command#backup',
    page: '/health',
    icon: DatabaseBackup,
  },
  {
    key: 'admin.search.action.backupCodes',
    title: 'Create backup codes',
    href: '/security/keys#backup-codes',
    page: '/security/keys',
    icon: KeyRound,
  },
]

/** The catalog words of an entry; none when the catalogs have no such key. */
export function searchWords(t: Translate, key: string): string {
  const words = t(`${key}.words`, '')
  return words === `${key}.words` ? '' : words
}

function entries(
  admin: AdminIdentity | null | undefined,
  t: Translate,
  targets: Target[]
): ConsoleSearchEntry[] {
  if (!admin) return []
  const pages = new Set(visibleAdminNav(admin).flatMap((s) => s.items.map((i) => i.url)))
  return targets
    .filter((x) => pages.has(x.page))
    .filter((x) => !x.permission || adminMayHave(admin, x.permission))
    .map((x) => ({
      href: x.href,
      label: t(x.key, x.title),
      keywords: [x.title, searchWords(t, x.key)],
      icon: x.icon,
    }))
}

export function consoleSearchGroups(admin: AdminIdentity | null | undefined, t: Translate) {
  return {
    fields: entries(admin, t, FIELDS),
    actions: entries(admin, t, CONSOLE_ACTIONS),
    sections: visibleAdminNav(admin as AdminIdentity).map((section) => ({
      section,
      items: section.items.map((item) => ({
        href: item.url,
        label: t(item.i18nKey, item.title),
        keywords: [
          item.title,
          section.title ?? '',
          ...(section.rail === 'settings' ? ['settings'] : []),
          ...(item.keywords ?? []),
          searchWords(t, item.i18nKey),
        ],
        icon: item.icon,
      })),
    })),
  }
}

const lower = (s: string) => s.normalize('NFC').toLowerCase()
const fold = (s: string) => foldDiacritics(s).toLowerCase()

/**
 * The palette's score. On top of commandFilter: a word typed with marks finds
 * only that word with those marks, an entry that lists the query as one of its
 * words ranks as high as a label, and several words found apart rank below the
 * same words found together.
 */
export function consoleFilter(value: string, search: string, keywords?: string[]): number {
  const score = commandFilter(value, search, keywords)
  if (score === 0) return 0
  const words = lower(search).split(/\s+/).filter(Boolean)
  const marked = words.filter((w) => fold(w) !== w)
  const all = lower(`${value} ${(keywords ?? []).join(', ')}`)
  if (!marked.every((w) => all.includes(w))) return 0
  const phrase = fold(words.join(' '))
  const own = (keywords ?? []).some((k) =>
    k.split(',').some((part) => fold(part.trim()) === phrase)
  )
  const inLabel = marked.every((w) => lower(value).includes(w))
  const ranked = own ? Math.max(score, 0.9) : inLabel ? score : Math.min(score, 0.4)
  return words.length > 1 && !fold(all).includes(phrase) ? ranked * 0.3 : ranked
}

/** Every entry that answers the query, best first (the palette's own order). */
export function searchConsole(
  admin: AdminIdentity | null | undefined,
  t: Translate,
  query: string
): { href: string; score: number }[] {
  const { fields, actions, sections } = consoleSearchGroups(admin, t)
  return [...sections.flatMap((s) => s.items), ...fields, ...actions]
    .map((e) => ({ href: e.href, score: consoleFilter(e.label, query, e.keywords) }))
    .filter((e) => e.score > 0)
    .sort((a, b) => b.score - a.score)
}
