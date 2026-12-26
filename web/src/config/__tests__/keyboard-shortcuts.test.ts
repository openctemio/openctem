/**
 * Help > Keyboard shortcuts must list only shortcuts the code handles. Each
 * entry is matched to the handler that implements it; a new entry needs a
 * handler here (and in the code), and removing a handler fails this test.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect, afterEach, vi } from 'vitest'
import { KEYBOARD_SHORTCUTS, shortcutsForShell } from '../keyboard-shortcuts'
import { getAppVersion } from '@/lib/app-version'
import { en, vi as vi_ } from '@/lib/i18n/dictionaries'

const src = (p: string) => readFileSync(join(process.cwd(), 'src', p), 'utf8')

/** id -> [file, pattern that only the real handler matches]. */
const HANDLERS: Record<string, [string, RegExp]> = {
  'command-palette': [
    'context/search-provider.tsx',
    /e\.key\.toLowerCase\(\) === 'k' && \(e\.metaKey \|\| e\.ctrlKey\)/,
  ],
  ask: [
    'features/assistant/components/assistant-provider.tsx',
    /e\.key\.toLowerCase\(\) === 'j' && \(e\.metaKey \|\| e\.ctrlKey\)/,
  ],
  'show-shortcuts': [
    'components/layout/sidebar-footer-links.tsx',
    /e\.key === '\?'[\s\S]*setShortcutsOpen\(true\)/,
  ],
  'toggle-sidebar': [
    'components/ui/sidebar.tsx',
    /SIDEBAR_KEYBOARD_SHORTCUT = 'b'[\s\S]*event\.key === SIDEBAR_KEYBOARD_SHORTCUT && \(event\.metaKey \|\| event\.ctrlKey\)/,
  ],
  'switch-organization': [
    'components/layout/team-switcher.tsx',
    /\(event\.metaKey \|\| event\.ctrlKey\) \|\| !event\.shiftKey[\s\S]*Digit\(\[1-9\]\)/,
  ],
  'create-scan': ['hooks/use-create-actions.ts', /id: 'scan',\s*chord: 's'/],
  'create-import': ['hooks/use-create-actions.ts', /id: 'import',\s*chord: 'i'/],
  'create-asset': ['hooks/use-create-actions.ts', /id: 'asset',\s*chord: 'a'/],
  'create-finding': ['hooks/use-create-actions.ts', /id: 'finding',\s*chord: 'f'/],
  'create-task': ['hooks/use-create-actions.ts', /id: 'task',\s*chord: 't'/],
  'open-finding': [
    'features/findings/components/finding-detail-drawer.tsx',
    /\(e\.metaKey \|\| e\.ctrlKey\) && e\.key === 'Enter'/,
  ],
  'open-activity': [
    'features/activity/components/activity-trigger.tsx',
    /e\.key !== 'c' && e\.key !== 'C'[\s\S]*e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey/,
  ],
  'next-finding': [
    'features/findings/hooks/use-drawer-navigation.ts',
    /e\.key !== 'j' && e\.key !== 'k'/,
  ],
  'previous-finding': [
    'features/findings/hooks/use-drawer-navigation.ts',
    /e\.key !== 'j' && e\.key !== 'k'/,
  ],
  triage: [
    'app/(dashboard)/findings/page.tsx',
    /e\.key !== 't' \|\| e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey/,
  ],
  'add-filter': [
    'features/shared/components/filter-button.tsx',
    /e\.key !== 'f' \|\| e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey/,
  ],
  'focus-search': [
    'features/shared/components/list-toolbar.tsx',
    /e\.key !== '\/' && e\.key !== 'f'[\s\S]*if \(e\.key === '\/'\)[\s\S]*input\.focus\(\)/,
  ],
  'open-filters': [
    'features/shared/components/list-toolbar.tsx',
    /aria-keyshortcuts="f"\]:not[\s\S]*trigger\.click\(\)/,
  ],
  'select-row': [
    'features/shared/components/data-table/data-table-selection.tsx',
    /e\.key\.toLowerCase\(\) !== 'x'[\s\S]*e\.shiftKey && anchor\.current[\s\S]*row\.toggleSelected\(\)/,
  ],
  'dismiss-selection': [
    'app/(dashboard)/findings/page.tsx',
    /e\.key !== 'd' \|\| e\.metaKey \|\| e\.ctrlKey \|\| e\.altKey[\s\S]*openDismissRef\.current\(\)/,
  ],
  'dismiss-reason': [
    'features/findings/components/bulk-dismiss-dialog.tsx',
    /n < 1 \|\| n > reasons\.length[\s\S]*setReason\(reasons\[n - 1\]\)/,
  ],
  'dismiss-submit': [
    'features/findings/components/bulk-dismiss-dialog.tsx',
    /\(e\.metaKey \|\| e\.ctrlKey\) && e\.key === 'Enter'[\s\S]*void submit\(\)/,
  ],
  'clear-selection': [
    'features/shared/components/bulk-action-bar.tsx',
    // Escape inside an open menu or dialog closes that, not the selection.
    /e\.key !== 'Escape' \|\| e\.defaultPrevented\) return[\s\S]*?closest\(POPUP_SELECTOR\)\) return\s*onClear\(\)/,
  ],
}

describe('keyboard shortcuts', () => {
  it('the create chords are handled: "n" on window after page handlers, the letter in capture', () => {
    const chords = src('hooks/use-create-chords.ts')
    expect(chords).toMatch(
      /CREATE_PREFIX = 'n'[\s\S]*e\.key !== CREATE_PREFIX[\s\S]*e\.defaultPrevented/
    )
    expect(chords).toMatch(/addEventListener\('keydown', onCapture, true\)/)
    expect(src('components/layout/header-create-menu.tsx')).toContain(
      'useCreateChords(actions, run)'
    )
  })

  it('every listed shortcut has a real handler', () => {
    expect(KEYBOARD_SHORTCUTS.map((s) => s.id).sort()).toEqual(Object.keys(HANDLERS).sort())
    for (const s of KEYBOARD_SHORTCUTS) {
      const [file, pattern] = HANDLERS[s.id]
      expect(src(file), `${s.id} in ${file}`).toMatch(pattern)
    }
  })

  it('the admin console (no command palette, no organizations) lists only the sidebar toggle and the shortcut list', () => {
    // The palette lives in SearchProvider, mounted by the dashboard layout only.
    expect(src('app/(dashboard)/layout.tsx')).toContain('<SearchProvider>')
    expect(
      shortcutsForShell('admin')
        .map((s) => s.id)
        .sort()
    ).toEqual(['show-shortcuts', 'toggle-sidebar'])
  })

  it('has en and vi strings for every shortcut and group', () => {
    const dicts = { en, vi: vi_ } as Record<string, Record<string, string>>
    for (const [locale, dict] of Object.entries(dicts)) {
      for (const s of KEYBOARD_SHORTCUTS) {
        expect(dict[`help.shortcut.${s.id}`], `${locale} help.shortcut.${s.id}`).toBeTruthy()
        expect(dict[`help.shortcutGroup.${s.group}`], `${locale} ${s.group}`).toBeTruthy()
      }
    }
    for (const s of KEYBOARD_SHORTCUTS)
      expect(en[`help.shortcut.${s.id}` as keyof typeof en]).toBe(s.label)
  })
})

describe('getAppVersion', () => {
  afterEach(() => vi.unstubAllEnvs())

  it('reads the release version and short commit baked in at build time', () => {
    vi.stubEnv('NEXT_PUBLIC_APP_VERSION', 'v0.9.0')
    vi.stubEnv('NEXT_PUBLIC_APP_COMMIT', '0123456789abcdef')
    expect(getAppVersion()).toEqual({ version: 'v0.9.0', commit: '01234567' })
  })

  it('reports nothing outside a release build (never package.json)', () => {
    vi.stubEnv('NEXT_PUBLIC_APP_VERSION', '')
    vi.stubEnv('NEXT_PUBLIC_APP_COMMIT', '')
    expect(getAppVersion()).toEqual({ version: undefined, commit: undefined })
  })
})
