/**
 * @vitest-environment node
 *
 * The first page of the SAML test pop-up. A console page may send forms only to
 * the console, so the post to the app and the redirect to the identity provider
 * need a page with a policy of its own. Exactly one path gets it.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { NextRequest } from 'next/server'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { GET } from '@console/app/saml-test-window/route'
import { SIGN_IN_TEST_WINDOW } from '@/lib/sign-in-test-window'
import { config, proxy } from '@console/proxy'

const CONSOLE = 'https://console.example.com'

function policy(path: string): string {
  const res = proxy(new NextRequest(`${CONSOLE}${path}`))
  return res.headers.get('content-security-policy') ?? ''
}

/** Every address the console serves a document at, with a value for each [param]. */
function consolePaths(): string[] {
  const root = join(__dirname, '../app')
  return readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter((f) => /(^|[\\/])(page\.tsx|route\.ts)$/.test(f))
    .map((f) =>
      `/${f.split(/[\\/]/).slice(0, -1).join('/')}`
        .replace(/\/\([^/]+\)/g, '')
        .replace(/\[[^/]+\]/g, 'x')
    )
    .map((p) => p || '/')
    .filter((p) => !p.startsWith('/api/'))
}

afterEach(() => vi.unstubAllEnvs())

describe('SAML test window', () => {
  it.each([
    ['https://app.example.com', 'https:'],
    ['http://127.0.0.1:8080', 'https: http:'],
    ['', "'none'"],
    ['not an address', "'none'"],
    ['javascript:alert(1)', "'none'"],
  ])('with the app at "%s" a form may go to %s', (app, targets) => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', app)
    expect(policy(SIGN_IN_TEST_WINDOW)).toBe(
      `default-src 'none'; form-action ${targets}; base-uri 'none'; frame-ancestors 'none'`
    )
  })

  it('is covered whatever headers a request carries', () => {
    expect(config.matcher).toContain(SIGN_IN_TEST_WINDOW)
  })

  it('is an empty form that names only the configured app', async () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', 'https://app.example.com/some/path')
    const res = GET()
    expect(res.headers.get('x-content-type-options')).toBe('nosniff')
    expect(res.headers.get('referrer-policy')).toBe('no-referrer')
    expect(res.headers.get('cache-control')).toBe('no-store')
    const html = await res.text()
    expect(html).toContain('<form method="post" data-app-origin="https://app.example.com">')
    expect(html).toContain('<input type="hidden" name="token">')
    expect(html).not.toMatch(/<script|value=| action=/)
  })

  it('names no app when none is configured', async () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', '')
    expect(await GET().text()).toContain('data-app-origin=""')
  })

  it('leaves every other console path with the strict policy', () => {
    vi.stubEnv('NEXT_PUBLIC_APP_URL', 'https://app.example.com')
    const paths = consolePaths()
    expect(paths).toContain(SIGN_IN_TEST_WINDOW)
    expect(paths.length).toBeGreaterThan(10)
    const others = [
      ...paths.filter((p) => p !== SIGN_IN_TEST_WINDOW),
      '/saml-test-window/',
      '/saml-test-window/x',
      '/saml-test-window-x',
      '/x/saml-test-window',
      '/SAML-TEST-WINDOW',
      '/saml-test%2Dwindow',
      '/organizations?next=/saml-test-window',
      '//saml-test-window',
    ]
    for (const p of others) expect(policy(p), p).toContain("form-action 'self'")
  })
})
