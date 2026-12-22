/**
 * The empty page the SAML test pop-up opens on. The console fills in the
 * one-time token and submits the form (features/saml/lib/use-saml-test.ts). The
 * app's origin comes from this server's configuration; the page has no script
 * and takes nothing from the request. Its policy is set in src/proxy.ts.
 */
import { appOrigin } from '@console/lib/saml-test-window'

export const dynamic = 'force-dynamic'

export function GET() {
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
