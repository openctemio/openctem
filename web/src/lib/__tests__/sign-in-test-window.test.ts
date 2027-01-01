/**
 * @vitest-environment node
 *
 * The web app's copy of the sign-in test pop-up page: its form ends at the
 * identity provider, so exactly one path gets a policy of its own. The page
 * itself and the console's paths are covered in
 * console/src/__tests__/saml-test-window.test.ts.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { NextRequest } from 'next/server'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { sessionCookieNames } from '@/lib/middleware/auth'
import { SIGN_IN_TEST_WINDOW } from '@/lib/sign-in-test-window'
import { proxy } from '@/proxy'

const APP = 'https://app.example.com'

function policy(path: string): string {
  // A signed-in owner with an organization open: only the shapes are read.
  const names = sessionCookieNames()
  const cookie = `${names.access}=aaaa.bbbb.cccc; ${names.tenant}=${encodeURIComponent('{"id":"t1"}')}`
  const res = proxy(new NextRequest(`${APP}${path}`, { headers: { cookie } }))
  return res.headers.get('content-security-policy') ?? ''
}

afterEach(() => vi.unstubAllEnvs())

describe('sign-in test window in the web app', () => {
  it('may post its form to https only', () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', APP)
    expect(policy(SIGN_IN_TEST_WINDOW)).toBe(
      "default-src 'none'; form-action https:; base-uri 'none'; frame-ancestors 'none'"
    )
  })

  it('leaves neighbouring paths with the policy of the other pages', () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', APP)
    for (const path of [
      '/settings/sign-in',
      `${SIGN_IN_TEST_WINDOW}/x`,
      `${SIGN_IN_TEST_WINDOW}-x`,
      `/x${SIGN_IN_TEST_WINDOW}`,
      `/settings/sign-in?next=${SIGN_IN_TEST_WINDOW}`,
    ]) {
      expect(policy(path), path).toContain('script-src')
    }
  })
})

// The bundler folds `const key = '...'; process.env[key]` into the build's
// value, so a published image would have no app address. Vitest cannot see
// that; the source shows it.
describe('the app address of the sign-in test window', () => {
  it('is read through runtimeEnv, never from process.env in place', () => {
    const source = readFileSync(join(__dirname, '../sign-in-test-window.ts'), 'utf8')
    expect(source).toContain("runtimeEnv('NEXT_PUBLIC_APP_URL')")
    expect(source).not.toContain('process.env')
  })
})
