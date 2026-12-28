/**
 * What the installed Next.js really does to a tab left open during an upgrade.
 * The tests take the answer and the errors from the package instead of writing
 * them down, so an update of Next.js that changes them fails a test.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const load = createRequire(join(process.cwd(), 'package.json'))

/** The answer of Next's own action handler to an action id it does not know. */
export async function nextUnknownActionAnswer(): Promise<Response> {
  ;(globalThis as { AsyncLocalStorage?: unknown }).AsyncLocalStorage ??= AsyncLocalStorage
  const { setManifestsSingleton } = load('next/dist/server/app-render/manifests-singleton')
  const { handleAction } = load('next/dist/server/app-render/action-handler')
  const { getServerActionRequestMetadata } = load('next/dist/server/lib/server-action-request-meta')
  const { ACTION_HEADER } = load('next/dist/client/components/app-router-headers')
  setManifestsSingleton({
    page: '/login/page',
    clientReferenceManifest: { clientModules: {}, rscModuleMapping: {}, edgeRscModuleMapping: {} },
    // No action is known here, so every id is one of another build.
    serverActionsManifest: { node: {}, edge: {}, encryptionKey: '' },
  })
  const req = {
    method: 'POST',
    headers: {
      [ACTION_HEADER]: '40' + 'b'.repeat(40),
      'content-type': 'text/plain;charset=UTF-8',
      host: 'console.example.com',
      origin: 'https://console.example.com',
      'x-forwarded-host': 'console.example.com',
    },
  }
  const headers = new Headers()
  const res = {
    statusCode: 200,
    setHeader: (k: string, v: string) => headers.set(k, v),
    getHeader: (k: string) => headers.get(k) ?? undefined,
  }
  await handleAction({
    req,
    res,
    serverActionRequestMetadata: getServerActionRequestMetadata(req),
    ComponentMod: {},
    generateFlight: async () => null,
    workStore: { page: '/login/page', route: '/login' },
    requestStore: { headers: new Headers(), phase: 'action' },
    serverActions: undefined,
    ctx: { renderOpts: { page: '/login/page' } },
    metadata: {},
  })
  return new Response('', { status: res.statusCode, headers })
}

/** The error Next's client throws for that answer. */
export function nextUnknownActionError(): Error {
  const { UnrecognizedActionError } = load('next/dist/client/components/unrecognized-action-error')
  return new UnrecognizedActionError('Server Action "x" was not found on the server.')
}

/**
 * The error of the bundler's browser runtime for a file that is gone. The
 * runtime ships in the package as part of Next's own analyzer page.
 */
export function nextMissingFileError(url: string): Error {
  const dir = join(process.cwd(), 'node_modules/next/dist/bundle-analyzer/_next/static/chunks')
  const file = existsSync(dir) ? readdirSync(dir).find((f) => /^turbopack-.*\.js$/.test(f)) : null
  if (!file) throw new Error('the bundler runtime is not where it was in the next package')
  const src = readFileSync(join(dir, file), 'utf8')
  const m = /Error\(`([^`$]*)\$\{chunkUrl\}[\s\S]{0,200}?\.name="(\w+)"/.exec(src)
  if (!m) throw new Error('the bundler runtime builds this error in another way now')
  const err = new Error(`${m[1]}${url} from module 1`)
  err.name = m[2]
  return err
}
