/**
 * Every field that is not covered well gets a suggestion: source, a short
 * reason, "x of y values matched" for choice fields, Accept and Change.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SuggestionLine } from '../components/suggestion-line'
import { fieldGroup, sortFieldsByState } from '../lib/mapping-utils'
import type { FieldMeta, FieldState, FieldSuggestion } from '../types/ticket-mapping.types'

const source: FieldSuggestion = {
  row: {
    id: 'suggest-customfield_102',
    source: { kind: 'attr', attr: 'finding.source_kind' },
    target: { field_id: 'customfield_102', name: 'Finding Source', schema: { type: 'option' } },
    direction: 'out',
    sync: 'always',
    transform: { kind: 'value_map', map: { pentest: 'Pentest' }, default: 'Loại khác' },
    suggested: true,
  },
  reason: 'values',
  matched: 8,
  total: 9,
  fallback: 'Loại khác',
  strong: true,
}

describe('SuggestionLine', () => {
  it('shows source, reason, match count and fallback, with Accept and Change', async () => {
    const onAccept = vi.fn()
    const onChange = vi.fn()
    render(
      <SuggestionLine
        suggestion={source}
        readOnly={false}
        onAccept={onAccept}
        onChange={onChange}
      />
    )
    expect(screen.getByText('← finding.source_kind')).toBeInTheDocument()
    expect(screen.getByText(/Option names match the values/)).toBeInTheDocument()
    expect(screen.getByText('8 of 9 values matched')).toBeInTheDocument()
    expect(screen.getByText('Others go to "Loại khác"')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Accept/ }))
    await userEvent.click(screen.getByRole('button', { name: /Change/ }))
    expect(onAccept).toHaveBeenCalledOnce()
    expect(onChange).toHaveBeenCalledOnce()
  })

  it('offers no actions read-only', () => {
    render(<SuggestionLine suggestion={source} readOnly onAccept={vi.fn()} onChange={vi.fn()} />)
    expect(screen.queryByRole('button')).toBeNull()
  })
})

describe('field groups', () => {
  it('orders needs you, mapped, worth adding, optional', () => {
    const f = (id: string): FieldMeta => ({
      id,
      name: id,
      required: false,
      has_default: false,
      schema: { type: 'string' },
    })
    const states = new Map<string, FieldState>([
      ['opt', { field_id: 'opt', name: 'opt', required: false, state: 'optional' }],
      [
        'worth',
        {
          field_id: 'worth',
          name: 'worth',
          required: false,
          state: 'optional',
          suggestion: source,
        },
      ],
      ['map', { field_id: 'map', name: 'map', required: true, state: 'mapped' }],
      ['need', { field_id: 'need', name: 'need', required: true, state: 'needs_you' }],
    ])
    expect(
      sortFieldsByState(['opt', 'worth', 'map', 'need'].map(f), states).map((x) => x.id)
    ).toEqual(['need', 'map', 'worth', 'opt'])
    expect(fieldGroup(states.get('worth'))).toBe('worth_adding')
    expect(fieldGroup(undefined)).toBe('optional')
  })
})
