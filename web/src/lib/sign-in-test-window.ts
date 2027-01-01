/**
 * The first page of the sign-in test pop-up, SAML and OpenID Connect (app/saml-test-window/route.ts of the
 * web app and of the console): its address, its policy, the page itself and the
 * app origin it may post to.
 *
 * Why it has a policy of its own: a page of either site may send forms only to
 * itself (`form-action 'self'`), and an about:blank pop-up inherits that, so
 * the browser refuses the post to the app (another origin for the console) and
 * the redirect to the identity provider that follows. Each src/proxy.ts
 * gives this policy to exactly this path; every other page keeps the strict one.
 */

import { runtimeEnv } from '@/lib/middleware/csp'

export const SIGN_IN_TEST_WINDOW = '/saml-test-window'

/**
 * The app's public origin, from this server's NEXT_PUBLIC_APP_URL (the API's
 * APP_URL), read when it runs: a value fixed when the image is built is not
 * the deployment's. Null when it is not set or is not an http(s) address.
 */
export function appOrigin(): string | null {
  try {
    // Read in place, even by a constant key, the bundler folds the build's value in.
    const u = new URL(runtimeEnv('NEXT_PUBLIC_APP_URL') ?? '')
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null
  } catch {
    return null
  }
}

/**
 * Nothing but one form post. Browsers apply form-action to the redirect that
 * follows too, and that one goes to the identity provider under test, so it
 * names a scheme and not the app's origin: https, and http only when the app
 * itself is served over http (a trial install). Without an app address no form
 * may be sent.
 */
export function buildSignInTestWindowCsp(origin: string | null): string {
  const targets = !origin ? "'none'" : origin.startsWith('http:') ? 'https: http:' : 'https:'
  return `default-src 'none'; form-action ${targets}; base-uri 'none'; frame-ancestors 'none'`
}

/**
 * The empty page the test pop-up opens on. The opener fills in the one-time
 * token and submits the form (features/sso/lib/sign-in-test.ts). The app's
 * origin comes from this server's configuration; the page has no script and
 * takes nothing from the request.
 */
export function signInTestWindowResponse(): Response {
  const page =
    '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign-in test</title></head>' +
    `<body><form method="post" data-app-origin="${appOrigin() ?? ''}">` +
    '<input type="hidden" name="token"></form></body></html>'
  return new Response(page, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
    },
  })
}
