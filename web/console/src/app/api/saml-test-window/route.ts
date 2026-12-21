/**
 * The empty page the SAML test pop-up opens on. The console fills in the
 * one-time token and submits the form (features/saml/lib/use-saml-test.ts).
 *
 * Why a page of its own: a console page may send forms only to the console
 * (`form-action 'self'`), and an about:blank pop-up inherits that policy, so
 * the browser would refuse the post to the app's address. Browsers apply
 * form-action to the redirect that follows as well, and that one goes to the
 * identity provider under test, so the page allows any http(s) target. It has
 * no script, no input from the request and no other content, and everything
 * else is denied.
 */
export const dynamic = 'force-static'

const PAGE =
  '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Sign-in test</title></head>' +
  '<body><form method="post" rel="noreferrer"><input type="hidden" name="token"></form></body></html>'

const CSP =
  "default-src 'none'; form-action https: http:; base-uri 'none'; frame-ancestors 'none'"

export function GET() {
  return new Response(PAGE, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': CSP,
    },
  })
}
