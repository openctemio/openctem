/**
 * Guard: the session token never reaches browser code, so no browser code
 * builds an `Authorization: Bearer` header. The access token lives in an
 * httpOnly cookie; browser requests go to the same-origin proxy
 * (src/app/api/v1/[...path]/route.ts), which attaches it on the server side.
 *
 * A Bearer header may be built only where the code runs on the server:
 * route handlers (route.ts), Server Action files ('use server') and the
 * server-only modules listed below. A new place outside those fails here.
 */
import fs from 'node:fs'
import path from 'node:path'

import { describe, expect, it } from 'vitest'

const WEB_ROOT = path.resolve(__dirname, '../../..')
const ROOTS = ['src', 'console/src'].map((r) => path.join(WEB_ROOT, r))

/** Server-only modules without a 'use server' directive, with the reason. */
const SERVER_ONLY: Record<string, string> = {
  // Called from the /auth/continue route handler only, with the cookie's token.
  'src/features/auth/lib/sign-in-landing.ts': 'server only (route handler helper)',
  // Called from the sign-out route handler and the sign-out action.
  'src/features/auth/lib/end-session.ts': 'server only (reads the HttpOnly cookies)',
}

/**
 * Browser code that shows a Bearer header as text for the user to copy, built
 * from a key the user created for an outside tool, never the session token.
 */
const NOT_SESSION: Record<string, string> = {
  'src/features/mcp-oauth/components/connect-panel.tsx':
    'config snippet for an outside client with its own key',
}

const BEARER = /Bearer\s*\$\{|['"`]Bearer\s+['"`]?\s*\+/

function sourceFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return []
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) {
      if (e.name === 'node_modules' || e.name === '__tests__' || e.name === 'generated') return []
      return sourceFiles(p)
    }
    if (!/\.(ts|tsx)$/.test(e.name) || /\.(test|spec)\.(ts|tsx)$/.test(e.name)) return []
    return [p]
  })
}

function runsOnServer(rel: string, src: string): boolean {
  if (/(^|\/)route\.ts$/.test(rel)) return true
  if (/^['"]use server['"];?\s*$/m.test(src)) return true
  return rel in SERVER_ONLY
}

describe('Bearer header guard', () => {
  const files = ROOTS.flatMap(sourceFiles)

  it('scans both apps', () => {
    expect(files.length).toBeGreaterThan(500)
  })

  it('builds a Bearer header only in server-side code', () => {
    const offenders = files
      .map((f) => ({ rel: path.relative(WEB_ROOT, f), src: fs.readFileSync(f, 'utf8') }))
      .filter(({ src }) => BEARER.test(src))
      .filter(({ rel, src }) => !runsOnServer(rel, src) && !(rel in NOT_SESSION))
      .map(({ rel }) => rel)
    expect(offenders).toEqual([])
  })

  it('every listed exception still builds one (the lists only shrink)', () => {
    for (const rel of [...Object.keys(SERVER_ONLY), ...Object.keys(NOT_SESSION)]) {
      const src = fs.readFileSync(path.join(WEB_ROOT, rel), 'utf8')
      expect(BEARER.test(src), rel).toBe(true)
    }
  })

  it('the auth store holds no token field', () => {
    const store = fs.readFileSync(path.join(WEB_ROOT, 'src/stores/auth-store.ts'), 'utf8')
    expect(store).not.toMatch(/\baccessToken\b|\brefreshToken\b/)
  })
})
