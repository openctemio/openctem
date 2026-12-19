/**
 * "By feature" on the role sheet: an opened feature lists its permissions as a
 * name and its id. A long id has no break point, so on a phone the row must
 * wrap and let both break, never push the sheet body sideways (390 px, 137 px
 * too wide on the Findings row).
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { RoleCapabilities } from '../role-capabilities'

const LONG = 'findings:evidence:reveal_sensitive_attachment_contents'

vi.mock('../../lib/authz-reference', async (orig) => ({
  ...(await orig<typeof import('../../lib/authz-reference')>()),
  useAuthzReference: () => ({
    unavailable: false,
    reference: {
      version: 1,
      permissions: [{ id: LONG, module: 'findings', name: 'Reveal sensitive attachment contents' }],
      roles: [],
      features: [
        {
          id: 'findings',
          title: 'Findings',
          description: 'Vulnerabilities',
          permissions: [LONG],
          routes: [],
        },
      ],
    },
  }),
}))

describe('RoleCapabilities on a phone', () => {
  it('lets a permission row wrap and its name and id break', async () => {
    render(<RoleCapabilities permissions={[LONG]} adminBypass={false} />)
    await userEvent.click(screen.getByText('Findings'))
    const row = screen.getByTestId('role-capability-permission')
    expect(row.className).toContain('flex-wrap')
    expect(row.className).toContain('min-w-0')
    expect(screen.getByText(LONG).className).toContain('[overflow-wrap:anywhere]')
    expect(screen.getByText('Reveal sensitive attachment contents').className).toContain(
      'break-words'
    )
    // The opened panel is not given a fixed wide indent on a phone.
    expect(row.parentElement?.parentElement?.className).not.toContain('px-10')
  })
})
