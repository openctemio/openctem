import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { VulnPhoneCard } from '../components/list/vuln-phone-card'
import type { VulnListItem } from '../types/list'

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/vulnerabilities',
  useSearchParams: () => new URLSearchParams(),
}))
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

function item(over: Partial<VulnListItem> = {}): VulnListItem {
  return {
    cve_id: 'CVE-2020-11023',
    in_catalog: true,
    title: 'jQuery passing HTML to DOM manipulation methods',
    aliases: [],
    severity: 'critical',
    cvss_score: 9.8,
    epss_score: 0.31,
    kev: true,
    kev_ransomware: false,
    exploit: false,
    exploit_maturity: 'none',
    worst_priority: 'P0',
    findings: 4,
    open_findings: 4,
    assets: 3,
    internet_facing_assets: 0,
    crown_jewel_assets: 0,
    products: [],
    fixed_versions: [],
    has_fix: false,
    past_sla: 0,
    in_task: 0,
    ...over,
  }
}

function card(over: Partial<VulnListItem> = {}) {
  return render(
    <VulnPhoneCard
      item={item(over)}
      selection={{ selectable: false, selected: false, onSelectedChange: vi.fn() }}
      onOpen={vi.fn()}
    />
  )
}

describe('VulnPhoneCard colour', () => {
  it('shows the priority as the shared badge', () => {
    const { container } = card()
    expect(
      container.querySelector('[data-slot="priority-badge"][data-priority="P0"]')
    ).not.toBeNull()
  })

  it('shows the severity as the shared badge with the score beside it', () => {
    const { container } = card()
    expect(container.querySelector('[data-slot="severity-badge"]')).not.toBeNull()
    expect(screen.getByText('9.8')).toBeInTheDocument()
  })

  it('shows known exploited as the shared KEV badge, not as a word in a sentence', () => {
    const { container } = card()
    expect(container.querySelector('[data-slot="kev-badge"]')).not.toBeNull()
  })

  it('keeps EPSS and assets as quiet text', () => {
    card()
    expect(screen.getByText('EPSS 31%')).toBeInTheDocument()
    expect(screen.getByText('3 assets')).toBeInTheDocument()
  })
})

describe('VulnPhoneCard row rhythm', () => {
  it('shows EPSS without a decimal so the row stays on one line at 390', () => {
    card({ epss_score: 0.3141 })
    expect(screen.getByText('EPSS 31%')).toBeInTheDocument()
  })

  it('never shows a small EPSS as 0%', () => {
    card({ epss_score: 0.004 })
    expect(screen.getByText('EPSS <1%')).toBeInTheDocument()
  })

  it('aligns the severity part and the plain facts on one centre line', () => {
    const { container } = card()
    const line = container.querySelector('[data-slot="meta-line"]')
    expect(line?.className).toContain('items-center')
    expect(line?.className).not.toContain('items-baseline')
  })

  it('writes "No signal" in the secondary text size, like the rest of the card', () => {
    const { container } = card({ kev: false })
    const slot = container.querySelector('[data-slot="vuln-card-signals"]')
    expect(slot?.textContent).toBe('No signal')
    expect(slot?.className).toContain('text-meta')
  })
})

describe('VulnPhoneCard signals', () => {
  it('draws KEV as a short chip of its own, before its due state and ransomware use', () => {
    const { container } = card({
      kev: true,
      kev_due_date: '2000-01-01T00:00:00Z',
      kev_ransomware: true,
      exploit: true,
    })
    const chips = [...container.querySelectorAll('[data-fit-key]')]
    expect(chips.map((c) => c.getAttribute('data-fit-key'))).toEqual([
      'kev',
      'kev-due',
      'ransomware',
      'ex',
    ])
    // A long KEV chip did not fit the column and folded into "+N".
    expect(chips.slice(0, 3).map((c) => c.textContent)).toEqual(['KEV', 'Past due', 'Ransomware'])
  })
})

describe('VulnPhoneCard fix', () => {
  it('names the version when one is known', () => {
    card({ fixed_versions: ['3.5.0'], has_fix: true })
    expect(screen.getByText('Fix 3.5.0')).toBeInTheDocument()
  })

  it('says a fix is known when the list knows one without a version', () => {
    card({ has_fix: true })
    expect(screen.getByText('Fix known')).toBeInTheDocument()
    expect(screen.queryByText(/No fix/)).toBeNull()
  })

  it('says the fix is not known, not that none exists', () => {
    card()
    expect(screen.getByText('Fix not known')).toBeInTheDocument()
    expect(screen.queryByText('No fix yet')).toBeNull()
  })
})
