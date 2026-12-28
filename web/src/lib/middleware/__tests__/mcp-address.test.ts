/**
 * @vitest-environment node
 *
 * POST /mcp, the usual wrong address of the MCP endpoint, gets a fixed 404
 * that names the right path (src/lib/middleware/mcp-address.ts). Nothing else
 * passes the CSRF check of src/proxy.ts.
 */
import { existsSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { NextRequest } from 'next/server'
import { describe, expect, it } from 'vitest'

import { proxy } from '@/proxy'

const APP = 'https://app.example.test'

const send = (url: string, method = 'POST', headers: Record<string, string> = {}) =>
  proxy(new NextRequest(`${APP}${url}`, { method, headers }))

describe('POST /mcp', () => {
  it('answers 404 and names the right path', async () => {
    const res = send('/mcp', 'POST', { authorization: 'Bearer not-a-real-token' })
    expect(res.status).toBe(404)
    expect(res.headers.get('content-type')).toBe('text/plain; charset=utf-8')
    expect(res.headers.get('x-content-type-options')).toBe('nosniff')
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(await res.text()).toBe('There is no MCP server here. Its path is /api/v1/mcp.\n')
  })

  it('says the same whatever the request carries, and sets no cookie', async () => {
    const plain = await send('/mcp').text()
    const res = send('/mcp?next=//evil.example', 'POST', {
      origin: 'https://evil.example',
      'x-forwarded-host': 'evil.example',
      'next-action': 'a'.repeat(40),
      cookie: 'csrf_token=x',
    })
    expect(res.status).toBe(404)
    expect(await res.text()).toBe(plain)
    expect(res.headers.get('set-cookie')).toBeNull()
    expect(res.headers.get('location')).toBeNull()
    expect(res.headers.get('access-control-allow-origin')).toBeNull()
    // Not handed on to a page or a Server Action.
    expect(res.headers.get('x-middleware-next')).toBeNull()
  })

  it.each([
    ['/mcp/', 'POST'],
    ['/MCP', 'POST'],
    ['/%6dcp', 'POST'],
    ['/mcp/x', 'POST'],
    ['/mcp/confirm/0199b6a0-1c2d-7e3f-8a9b-0c1d2e3f4a5b', 'POST'],
    ['/mcpx', 'POST'],
    ['/x/mcp', 'POST'],
    ['//mcp', 'POST'],
    ['/mcp', 'PUT'],
    ['/mcp', 'PATCH'],
    ['/mcp', 'DELETE'],
    ['/login', 'POST'],
    ['/settings/mcp', 'POST'],
  ])('leaves %s %s to the CSRF check', async (url, method) => {
    const res = send(url, method)
    expect(res.status).toBe(403)
  })

  it('leaves GET /mcp to the sign-in redirect', () => {
    expect(send('/mcp', 'GET').headers.get('location')).toContain('/login')
  })

  it('takes the path of no page', () => {
    // /mcp/confirm/{id} is one; /mcp itself is none, in any route group. A
    // group can stand in another and changes no path, so walk them all.
    const app = path.resolve(process.cwd(), 'src/app')
    const roots = (dir: string): string[] => [
      dir,
      ...readdirSync(path.join(app, dir), { withFileTypes: true })
        .filter((d) => d.isDirectory() && /^\([^.)]+\)$/.test(d.name))
        .flatMap((d) => roots(path.join(dir, d.name))),
    ]
    const groups = roots('')
    expect(groups).toEqual(expect.arrayContaining(['(auth)', '(dashboard)/(scoping)']))
    for (const group of groups)
      for (const file of ['page.tsx', 'page.ts', 'route.ts', 'route.tsx'])
        expect(existsSync(path.join(app, group, 'mcp', file)), `${group}/mcp/${file}`).toBe(false)
  })
})
