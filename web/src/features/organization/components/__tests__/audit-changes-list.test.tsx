import { describe, expect, it } from 'vitest'
import { render } from '@testing-library/react'

import { AuditChangesList } from '@/features/organization/components/audit-changes-list'

describe('AuditChangesList', () => {
  it('lets a long host name wrap at its dots, not inside a word', () => {
    const name = 'admin.payments-gateway.example.com'
    const { container } = render(
      <AuditChangesList changes={[{ field: 'pattern', before: null, after: name }]} />
    )
    const after = [...container.querySelectorAll('dd')].at(-1)!
    expect(after.textContent).toBe(name)
    expect(after.querySelectorAll('wbr')).toHaveLength(4)
  })
})
