import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AssigneeFacet } from '../assignee-facet'

const LAN = '11111111-1111-4111-8111-111111111111'
const MINH = '22222222-2222-4222-8222-222222222222'
vi.mock('../assignee-select', () => ({
  AssigneeSelect: ({ onChange }: { onChange: (u: { id: string; name: string }) => void }) => (
    <button onClick={() => onChange({ id: '22222222-2222-4222-8222-222222222222', name: 'Minh' })}>
      pick
    </button>
  ),
}))

function facet(search: string) {
  const onChange = vi.fn()
  const people = new Map([[LAN, 'Lan']])
  const ui = (s: string) => (
    <AssigneeFacet search={new URLSearchParams(s)} onChange={onChange} people={people} />
  )
  const view = render(ui(search))
  const last = () => onChange.mock.lastCall?.[0] as URLSearchParams
  return { last, show: () => view.rerender(ui(last().toString())) }
}

describe('AssigneeFacet', () => {
  it('adds a picked person to the filter, by name, and goes back to the first page', async () => {
    const { last, show } = facet(`severity=high&page=3&assigned_to=${LAN}`)
    expect(screen.getByRole('checkbox', { name: 'Lan' })).toBeChecked()
    await userEvent.click(screen.getByRole('button', { name: 'pick' }))
    expect(last().get('assigned_to')).toBe(`${LAN},${MINH}`)
    expect(last().get('severity')).toBe('high')
    expect(last().has('page')).toBe(false)
    show()
    await userEvent.click(screen.getByRole('checkbox', { name: 'Minh' }))
    expect(last().get('assigned_to')).toBe(LAN)
  })

  it('nobody and a person replace each other', async () => {
    const { last, show } = facet(`assigned_to=${LAN}`)
    await userEvent.click(screen.getByRole('checkbox', { name: 'No assignee yet' }))
    expect(last().toString()).toBe('assigned_to_null=true')
    show()
    await userEvent.click(screen.getByRole('button', { name: 'pick' }))
    expect(last().toString()).toBe(`assigned_to=${MINH}`)
  })
})
