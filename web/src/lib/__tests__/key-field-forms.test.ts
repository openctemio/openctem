/**
 * A browser takes a password field for a sign-in: it fills it, offers to save
 * what was typed and may replace the person's own saved password with a key.
 * Keys and tokens are therefore typed into a SecretField, in a form of their
 * own, never beside a password of a person.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'

const WEB = join(__dirname, '../../..')

function* sources(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === '__tests__' || e.name === 'node_modules') continue
    const p = join(dir, e.name)
    if (e.isDirectory()) yield* sources(p)
    else if (e.name.endsWith('.tsx') && !e.name.endsWith('.test.tsx')) yield p
  }
}

describe('forms with a key or a token', () => {
  it.each([
    'src/app/(dashboard)/settings/integrations/siem/page.tsx',
    'src/features/integrations/components/jira-webhook-dialog.tsx',
    'src/features/integrations/components/scanners/tenable-connector-dialog.tsx',
    'src/features/notifications/components/add-notification-dialog.tsx',
    'src/features/notifications/components/edit-notification-dialog.tsx',
    'src/features/pentest/components/campaign-secrets-section.tsx',
  ])('%s uses SecretField', (file) => {
    const source = readFileSync(join(WEB, file), 'utf8')
    expect(source).toContain('<SecretField')
    expect(source).not.toMatch(/type=("password"|\{[^}]*'password')/)
  })

  it('has no password of a person in the same component file', () => {
    const mixed: string[] = []
    let seen = 0
    for (const root of ['src', 'console/src']) {
      for (const path of sources(join(WEB, root))) {
        const source = readFileSync(path, 'utf8')
        if (!/<Secret(Field|Input)\b/.test(source)) continue
        seen++
        if (/<PasswordInput\b|autoComplete="(current|new)-password"/.test(source)) {
          mixed.push(relative(WEB, path))
        }
      }
    }
    expect(seen).toBeGreaterThan(5)
    expect(mixed).toEqual([])
  })
})
