/**
 * @vitest-environment node
 */
import { describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

const build = { version: 'v0.9.0', commit: '01234567', channel: 'release' }
vi.mock('@/lib/version/web-build-info', () => ({ resolveWebBuildInfo: async () => build }))

import { GET } from '../route'

const call = (cookie?: string) =>
  GET(
    new NextRequest('http://console.test/api/v1/admin/web-version', {
      headers: cookie ? { cookie } : undefined,
    })
  )

describe('GET /api/v1/admin/web-version', () => {
  it.each([undefined, 'auth_token=a.b.c', 'admin_session='])(
    'refuses a browser without a console session (%s)',
    async (cookie) => {
      const res = await call(cookie)
      expect(res.status).toBe(401)
      expect(JSON.stringify(await res.json())).not.toContain(build.commit)
    }
  )

  it('answers a console session with the build of the running console', async () => {
    const res = await call('admin_session=s')
    expect(res.status).toBe(200)
    expect(res.headers.get('Cache-Control')).toBe('private, no-store')
    await expect(res.json()).resolves.toEqual(build)
  })
})
