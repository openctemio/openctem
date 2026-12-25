/** The shared campaign pieces: the stage bar per kind, the kind marker and the window. */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { CampaignStageBar } from '../stage-bar'
import { CampaignKindBadge } from '../campaign-kind-badge'
import { CampaignStageChip } from '../campaign-stage-chip'
import { CampaignWindow, isPastEnd } from '../campaign-window'

const steps = () =>
  Array.from(document.querySelectorAll('[data-slot="stage-bar"] > li')).map((li) =>
    li.textContent?.trim()
  )

describe('CampaignStageBar', () => {
  it('names the Test steps and marks the current one', () => {
    render(<CampaignStageBar kind="test" stage="report" />)
    expect(steps()).toEqual(['Plan', 'Testing', 'Reporting', 'Follow up', 'Closed'])
    expect(screen.getByText('Reporting').closest('[aria-current="step"]')).toBeTruthy()
  })

  it('names the Fix steps', () => {
    render(<CampaignStageBar kind="fix" stage="work" />)
    expect(steps()).toEqual(['Plan', 'Fixing', 'Verifying', 'Closed'])
    expect(screen.getByText('Fixing').closest('[aria-current="step"]')).toBeTruthy()
  })

  it('shows on hold on the work step, said in words', () => {
    render(<CampaignStageBar kind="test" stage="on_hold" />)
    const here = document.querySelector('[aria-current="step"]')!
    expect(here.textContent).toContain('Testing')
    expect(here.textContent).toContain('On hold')
  })

  it('shows a cancelled campaign in place of Closed, with no step marked done', () => {
    render(<CampaignStageBar kind="fix" stage="canceled" />)
    expect(steps()).toEqual(['Plan', 'Fixing', 'Verifying', 'Canceled'])
    expect(document.querySelector('[aria-current="step"]')?.textContent).toBe('Canceled')
    expect(document.querySelectorAll('.lucide-check').length).toBe(0)
  })
})

describe('CampaignKindBadge', () => {
  it('is the shared classification tag: the word, no dot of its own', () => {
    render(<CampaignKindBadge kind="fix" />)
    const badge = document.querySelector('[data-slot="campaign-kind"]')!
    expect(badge.textContent).toBe('Fix')
    expect(badge.querySelector('[data-slot="tag"]')).not.toBeNull()
    expect(badge.querySelector('.rounded-full')).toBeNull()
  })
})

describe('CampaignStageChip', () => {
  it('names the work stage for the kind', () => {
    render(
      <>
        <CampaignStageChip kind="test" stage="work" />
        <CampaignStageChip kind="fix" stage="work" />
      </>
    )
    expect(screen.getByText('Testing')).toBeInTheDocument()
    expect(screen.getByText('Fixing')).toBeInTheDocument()
  })
})

describe('CampaignWindow', () => {
  const day = 86_400_000
  const iso = (d: number) => new Date(Date.now() + d * day).toISOString()

  it('names the calendar days themselves to a reader west of UTC', () => {
    vi.stubEnv('TZ', 'America/Los_Angeles')
    try {
      expect(new Date('2020-01-10T00:00:00Z').getDate()).toBe(9)
      render(
        <CampaignWindow
          campaign={{
            kind: 'test',
            stage: 'closed',
            start_date: '2020-01-01T00:00:00Z',
            end_date: '2020-01-10T00:00:00Z',
          }}
        />
      )
      expect(document.querySelector('[data-slot="campaign-window"]')!.textContent).toBe(
        'Jan 1, 2020 to Jan 10, 2020'
      )
    } finally {
      vi.unstubAllEnvs()
    }
  })

  it('says "to" between two dates, never a separator', () => {
    render(
      <CampaignWindow
        campaign={{ kind: 'test', stage: 'work', start_date: iso(-3), end_date: iso(9) }}
      />
    )
    const el = document.querySelector('[data-slot="campaign-window"]')!
    expect(el.textContent).toMatch(/ to /)
    expect(el.textContent).not.toMatch(/[·•]/)
    expect(el).not.toHaveAttribute('data-late')
  })

  it('shows both years when the window crosses a year', () => {
    render(
      <CampaignWindow
        campaign={{
          kind: 'test',
          stage: 'plan',
          start_date: '2030-12-20T00:00:00Z',
          end_date: '2031-01-10T00:00:00Z',
        }}
      />
    )
    const text = document.querySelector('[data-slot="campaign-window"]')!.textContent!
    expect(text).toMatch(/2030/)
    expect(text).toMatch(/2031/)
  })

  it('marks an end before the start with a short mark and the full words as its tooltip', () => {
    const year = new Date().getFullYear()
    render(
      <CampaignWindow
        campaign={{
          kind: 'fix',
          stage: 'plan',
          start_date: `${year}-07-14T00:00:00Z`,
          end_date: `${year}-06-14T00:00:00Z`,
        }}
      />
    )
    const el = document.querySelector('[data-slot="campaign-window"]')!
    expect(el).toHaveAttribute('data-reversed')
    expect(el.textContent).toMatch(/\(check dates\)/)
    expect(el.textContent!.length).toBeLessThan(40)
    expect(el).toHaveAttribute('title', 'Ends before it starts')
  })

  it('reads a Fix due date as "Due" and a Test end as "Ends"', () => {
    render(
      <>
        <CampaignWindow campaign={{ kind: 'fix', stage: 'work', end_date: iso(5) }} />
        <CampaignWindow campaign={{ kind: 'test', stage: 'plan', end_date: iso(5) }} />
      </>
    )
    expect(screen.getByText(/^Due /)).toBeInTheDocument()
    expect(screen.getByText(/^Ends /)).toBeInTheDocument()
  })

  it('marks an open campaign past its end as late in words, a closed one never', () => {
    expect(isPastEnd({ stage: 'work', end_date: iso(-2) })).toBe(true)
    expect(isPastEnd({ stage: 'closed', end_date: iso(-2) })).toBe(false)
    expect(isPastEnd({ stage: 'work', end_date: iso(0) })).toBe(false)
    render(<CampaignWindow campaign={{ kind: 'fix', stage: 'work', end_date: iso(-2) }} />)
    expect(screen.getByText(/\(late\)/)).toBeInTheDocument()
  })

  it('shows the empty cell with no dates', () => {
    render(<CampaignWindow campaign={{ kind: 'test', stage: 'plan' }} />)
    expect(document.querySelector('[data-slot="empty-cell"]')).not.toBeNull()
  })
})
