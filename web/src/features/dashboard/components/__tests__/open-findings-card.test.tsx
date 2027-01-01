import { describe, it, expect, beforeEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { loadDictionary } from '@/lib/i18n'
import { OpenFindingsCard } from '../open-findings-card'
import type { OpenFigures } from '../../hooks/use-ctem-dashboard'

const since = new Date(Date.now() - 2 * 86_400_000).toISOString()

const figures: OpenFigures = {
  work: 11,
  informational: 754,
  held: 0,
  not_seen_lately: 9,
  out_of_scope: 0,
  overdue: 0,
  informational_overdue: 0,
  rule: 3,
}

const link = (name: RegExp | string) => screen.getByRole('link', { name })

describe('OpenFindingsCard', () => {
  beforeEach(() => window.localStorage.clear())

  it('says the work and the informational findings apart, each a link to that list', () => {
    render(<OpenFindingsCard tenantId="t1" open={figures} />)
    expect(screen.getByText('Open findings')).toBeInTheDocument()
    expect(link('11 open findings')).toHaveAttribute(
      'href',
      '/findings?state=open&informational=false&verification_state_not=held'
    )
    expect(link('Plus 754 informational')).toHaveAttribute(
      'href',
      '/findings?state=open&informational=only&verification_state_not=held'
    )
    expect(link('9 not seen lately')).toHaveAttribute(
      'href',
      '/findings?state=open&informational=false&verification_state_not=held&observation=stale'
    )
    expect(screen.queryByText(/held for a check/)).toBeNull()
    expect(screen.queryByText(/real/i)).toBeNull()
  })

  it('hides the lines that are zero', () => {
    render(
      <OpenFindingsCard
        tenantId="t1"
        open={{ ...figures, informational: 0, not_seen_lately: 0, held: 1 }}
      />
    )
    expect(screen.queryByText(/informational/)).toBeNull()
    expect(screen.queryByText(/not seen lately/)).toBeNull()
    expect(link('1 held for a check')).toHaveAttribute(
      'href',
      '/findings?state=open&informational=true&verification_state=held'
    )
  })

  it('says 0 with the informational findings, and how many of them are overdue', () => {
    render(
      <OpenFindingsCard
        tenantId="t1"
        open={{ ...figures, work: 0, not_seen_lately: 0, informational_overdue: 3 }}
      />
    )
    expect(link('0 open findings')).toBeInTheDocument()
    expect(link('Plus 754 informational, 3 overdue')).toBeInTheDocument()
  })

  it('says not measured when nothing was ever found', () => {
    render(
      <OpenFindingsCard
        tenantId="t1"
        open={{ ...figures, work: 0, informational: 0, not_seen_lately: 0 }}
        neverFound
      />
    )
    expect(screen.getByText('Not measured')).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('tells the change once, and not after it is dismissed', () => {
    const changed = { ...figures, counted_this_way_since: since, before: { total: 765 } }
    const { unmount } = render(<OpenFindingsCard tenantId="t1" open={changed} />)
    expect(
      screen.getByText(
        'Informational findings are now counted apart. Before: 765. Now: 11, plus 754 informational. No finding was closed or deleted.'
      )
    ).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(screen.queryByText(/counted apart/)).toBeNull()
    unmount()
    render(<OpenFindingsCard tenantId="t1" open={changed} />)
    expect(screen.queryByText(/counted apart/)).toBeNull()
  })

  it('stops telling the change after 30 days', () => {
    const old = new Date(Date.now() - 31 * 86_400_000).toISOString()
    render(
      <OpenFindingsCard
        tenantId="t1"
        open={{ ...figures, counted_this_way_since: old, before: { total: 765 } }}
      />
    )
    expect(screen.queryByText(/counted apart/)).toBeNull()
  })

  it('reads in Vietnamese', async () => {
    await loadDictionary('vi')
    render(
      <I18nProvider locale="vi">
        <OpenFindingsCard tenantId="t1" open={figures} />
      </I18nProvider>
    )
    expect(await screen.findByText('Phát hiện đang mở')).toBeInTheDocument()
    expect(screen.getByText('Thêm 754 mức thông tin')).toBeInTheDocument()
    expect(screen.getByText('Trong đó 9 lâu không thấy')).toBeInTheDocument()
  })
})
