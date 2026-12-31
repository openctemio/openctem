import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { NextRequest } from 'next/server'

// redirect() never returns in Next.js: it throws, and so does the mock.
class Redirect extends Error {
  constructor(public to: string) {
    super(`redirect:${to}`)
  }
}

const jar = new Map<string, string>()
const deletedAt: string[] = []
vi.mock('next/headers', () => ({
  cookies: vi.fn(async () => ({
    get: (name: string) => (jar.has(name) ? { name, value: jar.get(name) } : undefined),
    delete: ({ name, path }: { name: string; path: string }) => {
      jar.delete(name)
      deletedAt.push(`${name} ${path}`)
    },
  })),
}))
vi.mock('next/navigation', () => ({
  redirect: vi.fn((to: string) => {
    throw new Redirect(to)
  }),
}))
const prepareLanding = vi.fn()
vi.mock('@/features/auth/lib/sign-in-landing', () => ({
  prepareLanding: (...args: unknown[]) => prepareLanding(...args),
}))

import { GET } from '../route'

async function open(query = ''): Promise<string> {
  const nextUrl = new URL(`https://app.example.com/auth/continue${query}`)
  try {
    await GET({ nextUrl } as unknown as NextRequest)
  } catch (e) {
    if (e instanceof Redirect) return e.to
    throw e
  }
  throw new Error('the handler returned without a redirect')
}

describe('/auth/continue', () => {
  beforeEach(() => {
    jar.clear()
    deletedAt.length = 0
    prepareLanding.mockReset()
    prepareLanding.mockResolvedValue({ kind: 'choose' })
  })

  it('an organization in the address has no effect', async () => {
    expect(await open('?org=acme&next=%2Ffindings')).toBe('/select-tenant?next=%2Ffindings')
    expect(prepareLanding).toHaveBeenCalledWith(undefined)
  })

  it('the organization the callback left counts once', async () => {
    jar.set('sso_landing', 'acme')
    await open('?org=other')
    await open()
    expect(prepareLanding.mock.calls).toEqual([['acme'], [undefined]])
    expect(deletedAt[0]).toBe('sso_landing /auth/continue')
  })

  it.each(['signed_out', 'unavailable', 'account'])(
    'a landing that opens nothing leaves none behind: %s',
    async (kind) => {
      jar.set('sso_landing', 'acme')
      prepareLanding.mockResolvedValue({ kind })
      await open()
      expect(jar.has('sso_landing')).toBe(false)
    }
  )

  it('is deleted before anything is decided, so an error leaves none either', async () => {
    jar.set('sso_landing', 'acme')
    prepareLanding.mockRejectedValue(new Error('no answer'))
    await expect(open()).rejects.toThrow('no answer')
    expect(jar.has('sso_landing')).toBe(false)
  })
})
