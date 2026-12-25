import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const incoming = vi.hoisted(() => ({ cookie: '' }))
vi.mock('next/headers', () => ({
  headers: async () => new Headers(incoming.cookie ? { cookie: incoming.cookie } : {}),
}))

import {
  refreshSessionOnce,
  resetServerRefreshFlights,
  type ServerRefreshResult,
} from '../server-refresh'

const BROWSER = `refresh_bind=${'a'.repeat(64)}`
const OTHER = `refresh_bind=${'b'.repeat(64)}`

const ok: ServerRefreshResult = {
  ok: true,
  status: 200,
  accessToken: 'access',
  refreshToken: 'rotated',
  expiresIn: 900,
  tenantId: 't1',
  tenantSlug: 'org',
  role: 'member',
}
const refused: ServerRefreshResult = { ok: false, status: 401, code: 'REFRESH_TOKEN_REUSED' }

const refreshAs = (cookie: string, call: () => Promise<ServerRefreshResult>) => {
  incoming.cookie = cookie
  return refreshSessionOnce('rt', 't1', call)
}

describe('a remembered refresh belongs to the browser that made it', () => {
  beforeEach(() => resetServerRefreshFlights())
  afterEach(() => resetServerRefreshFlights())

  it.each([
    ['no binding', ''],
    ['another binding', OTHER],
    ['a malformed binding', 'refresh_bind=x'],
  ])('asks the API again for the same token with %s', async (_name, cookie) => {
    const call = vi
      .fn(async (): Promise<ServerRefreshResult> => ok)
      .mockResolvedValueOnce(ok)
      .mockResolvedValueOnce(refused)
    expect(await refreshAs(BROWSER, call)).toEqual(ok)
    expect(await refreshAs(cookie, call)).toEqual(refused)
    expect(call).toHaveBeenCalledTimes(2)
  })

  it('keeps the answer of the browser when another client was refused', async () => {
    const call = vi
      .fn(async (): Promise<ServerRefreshResult> => ok)
      .mockResolvedValueOnce(ok)
      .mockResolvedValueOnce(refused)
    await refreshAs(BROWSER, call)
    await refreshAs('', call)
    expect(await refreshAs(BROWSER, call)).toEqual(ok)
    expect(call).toHaveBeenCalledTimes(2)
  })

  it('one browser still shares one refresh, parallel and late', async () => {
    const call = vi.fn(async (): Promise<ServerRefreshResult> => ok)
    await Promise.all([refreshAs(BROWSER, call), refreshAs(BROWSER, call)])
    await refreshAs(BROWSER, call)
    expect(call).toHaveBeenCalledTimes(1)
  })

  it.each([
    ['another browser', OTHER],
    ['the browser that received its binding since', BROWSER],
  ])('a refresh made without a binding is not shared with %s', async (_name, cookie) => {
    const call = vi
      .fn(async (): Promise<ServerRefreshResult> => ok)
      .mockResolvedValueOnce(ok)
      .mockResolvedValueOnce(refused)
    expect(await refreshAs('', call)).toEqual(ok)
    expect(await refreshAs(cookie, call)).toEqual(refused)
    expect(call).toHaveBeenCalledTimes(2)
  })
})
