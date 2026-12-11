import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

/**
 * Dialogs and forms show a missing or wrong value one way: a translated
 * message under each field, all at once (FormDialog or FieldError, never the
 * browser's own bubble). The bubble is always in the browser's language, shows
 * one field at a time, and sits beside the inline errors and toasts of the
 * other forms (UX-102, UX-119).
 *
 * A form that sets the HTML `required` attribute, or an email/url input type
 * that the browser validates, without `noValidate` on its form gets the
 * bubble. FormDialog sets `noValidate` itself. This guard refuses a new such
 * file; BASELINE is the list still to convert, and it only shrinks.
 */
const SRC = path.resolve(__dirname, '../..')

function files(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === '__tests__' || name === 'node_modules') continue
    const full = path.join(dir, name)
    if (statSync(full).isDirectory()) files(full, out)
    else if (name.endsWith('.tsx') && !name.endsWith('.test.tsx')) out.push(full)
  }
  return out
}

/** A form (or dialog form) whose controls ask the browser to validate. */
export function usesNativeValidation(source: string): boolean {
  const hasForm = /<(form|DialogForm|ModalForm)\b/.test(source)
  if (!hasForm || /\bnoValidate\b/.test(source)) return false
  return /\srequired(\s|=\{true\}|\/|>)/.test(source) || /type="(email|url)"/.test(source)
}

const BASELINE = new Set<string>([
  'app/(auth)/forgot-password/page.tsx',
  'app/(dashboard)/(validation)/control-testing/page.tsx',
  'app/(dashboard)/settings/scim/page.tsx',
  'components/security/step-up-dialog.tsx',
  'features/api-keys/components/generate-key-dialog.tsx',
  'features/asset-lifecycle/components/lifecycle-settings-form.tsx',
  'features/auth/components/login-form.tsx',
  'features/auth/components/register-form.tsx',
  'features/auth/components/resend-verification.tsx',
  'features/findings/components/create-finding-dialog.tsx',
  'features/notifications/components/add-notification-dialog.tsx',
  'features/notifications/components/edit-notification-dialog.tsx',
  'features/organization/components/add-user-dialog.tsx',
  'features/organization/components/invite-user-dialog.tsx',
  'features/organization/components/member-access-dialog.tsx',
  'features/organization/components/trusted-organizations.tsx',
  'features/scm-connections/components/add-connection-dialog.tsx',
  'features/secret-store/components/add-credential-dialog.tsx',
  'features/tools/components/add-tool-dialog.tsx',
])

describe('native browser validation in forms', () => {
  const offenders = files(SRC)
    .filter((f) => usesNativeValidation(readFileSync(f, 'utf8')))
    .map((f) => path.relative(SRC, f).split(path.sep).join('/'))
    .sort()

  it('no new form relies on the browser bubble: use FormDialog or noValidate with FieldError', () => {
    expect(offenders.filter((f) => !BASELINE.has(f))).toEqual([])
  })

  it('the baseline only shrinks: a converted form leaves it', () => {
    expect([...BASELINE].filter((f) => !offenders.includes(f))).toEqual([])
  })

  it('reads a form the way the browser does', () => {
    expect(usesNativeValidation('<DialogForm onSubmit={s}><Input required /></DialogForm>')).toBe(
      true
    )
    expect(usesNativeValidation('<form noValidate><Input required /></form>')).toBe(false)
    expect(usesNativeValidation('<form><Input type="email" /></form>')).toBe(true)
    expect(usesNativeValidation('<Input required />')).toBe(false)
  })
})
