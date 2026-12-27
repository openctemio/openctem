/**
 * The keyboard shortcuts the app actually handles, listed by Help > Keyboard
 * shortcuts. Only shortcuts with a real handler belong here:
 * src/config/__tests__/keyboard-shortcuts.test.ts checks each entry against the
 * code that implements it, so a shortcut cannot be advertised without existing
 * (or keep being advertised after its handler is removed).
 */

/**
 * A key in a combination. `mod` is Cmd on macOS and Ctrl elsewhere, `shift` is
 * Shift; anything else is shown as written ("K", "Enter", "1-9").
 */
export type ShortcutKey = 'mod' | 'shift' | 'esc' | (string & {})

/** Where the shortcut works. The admin console has no palette or org switcher. */
export type ShortcutShell = 'app' | 'admin'

export interface KeyboardShortcut {
  /** Stable id. i18n key: `help.shortcut.<id>`. */
  id: string
  /** English description, sentence case. */
  label: string
  keys: ShortcutKey[]
  /** The keys are pressed one after the other ("C then S"), not together. */
  sequence?: boolean
  /** i18n key: `help.shortcutGroup.<group>`. */
  group: 'general' | 'create' | 'findings' | 'lists'
  shells: ShortcutShell[]
}

export const KEYBOARD_SHORTCUT_GROUPS: Record<KeyboardShortcut['group'], string> = {
  general: 'General',
  create: 'Create',
  findings: 'Finding details',
  lists: 'Lists',
}

export const KEYBOARD_SHORTCUTS: KeyboardShortcut[] = [
  {
    id: 'command-palette',
    label: 'Search pages and settings',
    keys: ['mod', 'K'],
    group: 'general',
    shells: ['app'],
  },
  {
    id: 'ask',
    label: 'Ask about your data or the product',
    keys: ['mod', 'J'],
    group: 'general',
    shells: ['app'],
  },
  {
    id: 'show-shortcuts',
    label: 'Show the keyboard shortcuts',
    keys: ['?'],
    group: 'general',
    shells: ['app', 'admin'],
  },
  {
    id: 'toggle-sidebar',
    label: 'Show or hide the sidebar',
    keys: ['mod', 'B'],
    group: 'general',
    shells: ['app', 'admin'],
  },
  {
    id: 'switch-organization',
    label: 'Switch to organization 1-9',
    keys: ['mod', 'shift', '1-9'],
    group: 'general',
    shells: ['app'],
  },
  {
    id: 'create-scan',
    label: 'New scan',
    keys: ['N', 'S'],
    sequence: true,
    group: 'create',
    shells: ['app'],
  },
  {
    id: 'create-import',
    label: 'Import results',
    keys: ['N', 'I'],
    sequence: true,
    group: 'create',
    shells: ['app'],
  },
  {
    id: 'create-asset',
    label: 'Add asset',
    keys: ['N', 'A'],
    sequence: true,
    group: 'create',
    shells: ['app'],
  },
  {
    id: 'create-finding',
    label: 'New finding',
    keys: ['N', 'F'],
    sequence: true,
    group: 'create',
    shells: ['app'],
  },
  {
    id: 'create-task',
    label: 'Remediation task',
    keys: ['N', 'T'],
    sequence: true,
    group: 'create',
    shells: ['app'],
  },
  {
    id: 'open-finding',
    label: 'Open the full finding page',
    keys: ['mod', 'Enter'],
    group: 'findings',
    shells: ['app'],
  },
  {
    id: 'open-activity',
    label: 'Open activity and write a comment',
    keys: ['C'],
    group: 'findings',
    shells: ['app'],
  },
  {
    id: 'next-finding',
    label: 'Open the next finding in the list',
    keys: ['J'],
    group: 'findings',
    shells: ['app'],
  },
  {
    id: 'previous-finding',
    label: 'Open the previous finding in the list',
    keys: ['K'],
    group: 'findings',
    shells: ['app'],
  },
  {
    id: 'triage',
    label: 'Open the findings to triage',
    keys: ['T'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'focus-search',
    label: 'Search the list',
    keys: ['/'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'open-filters',
    label: 'Open the list filters',
    keys: ['F'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'add-filter',
    label: 'Add a filter (findings and assets lists)',
    keys: ['F'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'select-row',
    label: 'Select the focused row (Shift+X selects a range)',
    keys: ['X'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'dismiss-selection',
    label: 'Dismiss the selected findings',
    keys: ['D'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'dismiss-reason',
    label: 'Pick a reason in Dismiss',
    keys: ['1-7'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'dismiss-submit',
    label: 'Dismiss from the Dismiss dialog',
    keys: ['mod', 'Enter'],
    group: 'lists',
    shells: ['app'],
  },
  {
    id: 'clear-selection',
    label: 'Clear the selected rows',
    keys: ['esc'],
    group: 'lists',
    shells: ['app'],
  },
]

/** The shortcuts that work in `shell`, in display order. */
export function shortcutsForShell(shell: ShortcutShell): KeyboardShortcut[] {
  return KEYBOARD_SHORTCUTS.filter((s) => s.shells.includes(shell))
}
