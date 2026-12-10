import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueueCaption } from '../components/queue-caption'

vi.mock('@/components/link', () => ({
  default: ({ href, children, ...p }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...p}>
      {children}
    </a>
  ),
}))

describe('QueueCaption', () => {
  it('links to the full list when the queue holds more than it shows', () => {
    render(
      <QueueCaption shown={15} total={216} moreHref="/findings?view=mine" onRefresh={() => {}} />
    )
    expect(screen.getByText('Top 15 of 216')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View all 216 in Findings' })).toHaveAttribute(
      'href',
      '/findings?view=mine'
    )
  })

  it('shows no link when everything is on screen', () => {
    render(<QueueCaption shown={5} total={5} moreHref="/findings" onRefresh={() => {}} />)
    expect(screen.queryByRole('link')).toBeNull()
  })
})
