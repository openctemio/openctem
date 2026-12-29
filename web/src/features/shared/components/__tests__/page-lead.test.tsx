import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ListCount } from '../list-title-row'
import { PageLead } from '../page-lead'
import { PageStack } from '../page-stack'

const lead = () => document.querySelector<HTMLElement>('[data-slot="page-lead"]')!
const about = () => screen.queryByRole('button', { name: 'About this page' })

describe('PageLead', () => {
  it('names the list, its count and one fact, with the actions at the end', () => {
    render(
      <PageLead
        title="All assets"
        count={<ListCount total={214} failed={false} />}
        state="12 without an owner"
        help="Everything that can be attacked."
      >
        <button type="button">Refresh</button>
      </PageLead>
    )
    expect(screen.getByRole('heading', { level: 2, name: 'All assets' })).toBeInTheDocument()
    expect(lead()).toHaveTextContent('214')
    expect(lead()).toHaveTextContent('12 without an owner')
    expect(screen.getByRole('button', { name: 'Refresh' }).parentElement).toHaveClass('ms-auto')
  })

  it('is one control high whatever it holds, on a phone too', () => {
    const { rerender } = render(<PageLead title="Changes" />)
    expect(lead()).toHaveClass('min-h-control', 'max-md:min-h-control-touch')
    rerender(<PageLead state="Nothing needs attention" />)
    expect(lead()).toHaveClass('min-h-control', 'max-md:min-h-control-touch')
    expect(lead()).not.toHaveClass('max-md:sr-only')
  })

  it('after a name the fact moves behind the info button on a phone', async () => {
    render(<PageLead title="Changes" state="last 7 days" />)
    expect(document.querySelector('[data-slot="page-lead-state"]')).toHaveClass('max-md:hidden')
    // Nothing else is behind it, so only a phone draws the button.
    expect(about()).toHaveClass('md:hidden')
    await userEvent.click(about()!)
    expect(await screen.findByRole('dialog')).toHaveTextContent('last 7 days')
  })

  it('a sentence without a name stays on a phone', () => {
    render(<PageLead state="Teams decide which assets a person sees" />)
    expect(document.querySelector('[data-slot="page-lead-state"]')).not.toHaveClass('max-md:hidden')
    expect(about()).toBeNull()
  })

  it('view only takes the place of the fact, which stays behind the info button', async () => {
    render(<PageLead state="Teams decide" help="Organize members into teams." viewOnly />)
    expect(document.querySelector('[data-slot="page-lead-state"]')).toHaveTextContent(
      'View only. An administrator can change this.'
    )
    await userEvent.click(about()!)
    const panel = await screen.findByRole('dialog')
    expect(panel).toHaveTextContent('Teams decide')
    expect(panel).toHaveTextContent('Organize members into teams.')
  })

  it('late news is announced in place of the fact, with no row of its own', () => {
    const { rerender } = render(<PageLead title="Runs" state="last 7 days" />)
    const before = lead().children.length
    rerender(<PageLead title="Runs" state="last 7 days" status="Showing the last known data" />)
    expect(screen.getByRole('status')).toHaveTextContent('Showing the last known data')
    expect(lead().children).toHaveLength(before)
  })

  it('has no info button when nothing is behind it', () => {
    render(<PageLead title="Changes" count={<ListCount total={0} loading failed={false} />} />)
    expect(about()).toBeNull()
    // Loading: the name at once, a bar where the number comes.
    expect(document.querySelector('[data-slot="list-count"]')).toHaveTextContent('')
  })

  it('a stack places it 16 px under tabs, 8 under a header and 16 over the next block', () => {
    render(
      <PageStack data-testid="stack">
        <PageLead title="Changes" />
      </PageStack>
    )
    const cls = screen.getByTestId('stack').className
    expect(cls).toContain('+[data-slot=page-lead]]:mt-[calc(var(--sp-section)-var(--sp-page))]')
    expect(cls).toContain(
      '[&>[data-slot=page-header]+[data-slot=page-lead]]:mt-[calc(var(--sp-2)-var(--sp-page))]'
    )
    expect(cls).toContain('[&>[data-slot=page-lead]+*]:mt-[calc(var(--sp-section)-var(--sp-page))]')
  })
})
