import { describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import { ComponentPhoneCard } from '../component-phone-card'
import type { ComponentPackage } from '../../api/types'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/components',
  useSearchParams: () => new URLSearchParams(),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

const pkg = {
  id: 'p1',
  name: 'lodash',
  ecosystem: 'npm',
  purl_type: 'npm',
  purl: 'pkg:npm/lodash',
  versions_in_use: 2,
  assets: 3,
  direct_links: 1,
  transitive_links: 1,
  vulnerabilities: { critical: 1, high: 2 },
  kev: 1,
  fix_available: false,
  licenses: [],
  risk_score: 92,
  first_seen_at: '2026-01-01T00:00:00Z',
  last_seen_at: '2026-01-02T00:00:00Z',
} as unknown as ComponentPackage

describe('ComponentPhoneCard colour', () => {
  it('shows the vulnerability counts and the KEV mark as the desktop chips, not as a sentence', () => {
    const { container } = render(<ComponentPhoneCard item={pkg} onOpen={vi.fn()} />)
    expect(container.querySelector('[data-slot="chip-list"]')).not.toBeNull()
    expect(container.textContent).not.toContain('1 critical, 2 high')
  })
})

describe('ComponentPhoneCard without findings', () => {
  it('says only that no findings are open, not that the package has no weakness or no risk', () => {
    const { container } = render(
      <ComponentPhoneCard
        item={{
          ...pkg,
          vulnerabilities: { critical: 0, high: 0, medium: 0, low: 0 },
          kev: 0,
          risk_score: 0,
        }}
        onOpen={vi.fn()}
      />
    )
    expect(container.textContent).toContain('No open findings')
    expect(container.textContent).not.toMatch(/No open vulnerabilities|Risk 0/)
  })
})
