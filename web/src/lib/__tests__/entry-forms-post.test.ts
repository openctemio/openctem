import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

/** Every form of the sign-in pages names its method. */
const ROOT = path.resolve(__dirname, '../../..')
const PLACES = [
  'src/app/(auth)',
  'src/features/auth/components',
  'src/features/mcp-oauth/components/device-code-view.tsx',
  'src/features/tenant/components/create-team-form.tsx',
  'console/src/app/login',
]

function files(at: string): string[] {
  if (statSync(at).isFile()) return [at]
  return readdirSync(at).flatMap((name) => files(path.join(at, name)))
}

describe('forms of the sign-in pages', () => {
  const forms = PLACES.flatMap((place) => files(path.join(ROOT, place)))
    .filter((file) => file.endsWith('.tsx') && !file.includes('.test.'))
    .flatMap((file) =>
      [...readFileSync(file, 'utf8').matchAll(/<form\b[\s\S]{0,60}/g)].map((m) => ({
        file: path.relative(ROOT, file),
        start: m[0],
      }))
    )

  it('are found', () => expect(forms.length).toBeGreaterThanOrEqual(9))

  it('say method="post", as one of their first attributes', () => {
    const without = forms.filter((f) => !f.start.includes('method="post"')).map((f) => f.file)
    expect(without).toEqual([])
  })
})
