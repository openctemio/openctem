/** A person in one organization sees the same commands as before. */
import { describe, expect, it } from 'vitest'

import { buildSetup } from '../lib/client-setup'
import { buildSnippets } from '../lib/client-snippets'

const url = 'https://ctem.example/api/v1/mcp'

describe('the commands for one organization', () => {
  it('are unchanged', () => {
    expect(buildSetup(url)).toMatchSnapshot()
    expect(buildSnippets(url, 'octc_1')).toMatchSnapshot()
  })
})
