/**
 * @vitest-environment node
 *
 * The form page of the SAML test popup. A console page's own policy lets a
 * form go only to the console, so the post to the app (and the redirect to the
 * identity provider) needs this page's wider form-action; everything else on
 * the page stays closed.
 */
import { describe, expect, it } from 'vitest'

import { GET } from '@console/app/api/saml-test-window/route'
import { buildConsoleCsp } from '@console/lib/csp'

describe('SAML test window', () => {
  it('may post to the app and the identity provider, and allows nothing else', async () => {
    const res = GET()
    expect(res.headers.get('content-security-policy')).toBe(
      "default-src 'none'; form-action https: http:; base-uri 'none'; frame-ancestors 'none'"
    )
    const html = await res.text()
    expect(html).toContain('<form method="post"')
    expect(html).toContain('<input type="hidden" name="token">')
    expect(html).not.toMatch(/<script|value=|action=/)
  })

  it('leaves the policy of the console pages as strict as it was', () => {
    expect(buildConsoleCsp('n', false)).toContain("form-action 'self'")
  })
})
