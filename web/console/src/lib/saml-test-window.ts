/**
 * The first page of the sign-in test pop-up, SAML and OpenID Connect (app/saml-test-window/route.ts): its
 * address, its policy and the app origin it may post to.
 *
 * Why it has a policy of its own: a console page may send forms only to the
 * console (`form-action 'self'`), and an about:blank pop-up inherits that, so
 * the browser refuses the post to the app, which is another origin. src/proxy.ts
 * gives this policy to exactly this path; every other page keeps the strict one.
 */

export const SAML_TEST_WINDOW = '/saml-test-window'

/**
 * The app's public origin, from this server's NEXT_PUBLIC_APP_URL (the API's
 * APP_URL). Read by a computed key: a literal one is fixed when the image is
 * built. Null when it is not set or is not an http(s) address.
 */
export function appOrigin(): string | null {
  const key = 'NEXT_PUBLIC_APP_URL'
  try {
    const u = new URL(process.env[key] ?? '')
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
export function buildSamlTestWindowCsp(origin: string | null): string {
  const targets = !origin ? "'none'" : origin.startsWith('http:') ? 'https: http:' : 'https:'
  return `default-src 'none'; form-action ${targets}; base-uri 'none'; frame-ancestors 'none'`
}
