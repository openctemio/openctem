/**
 * One compact checklist of the fields that need the admin, each with its
 * fix, instead of one red banner per field.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { NeedsYouChecklist } from '../components/needs-you-checklist'
import { mappingStatusText } from '../lib/mapping-status'
import type { FieldState, MappingRow } from '../types/ticket-mapping.types'

const row = (field: string, attr: string): MappingRow => ({
  id: `suggest-${field}`,
  source: { kind: 'attr', attr },
  target: { field_id: field, name: field, schema: { type: 'option' } },
  direction: 'out',
  sync: 'always',
  transform: { kind: 'value_map', map: {} },
  suggested: true,
})

const states: FieldState[] = [
  {
    field_id: 'cf_sev',
    name: 'Severity',
    required: true,
    state: 'needs_you',
    reason: 'unmapped',
    suggestion: { row: row('cf_sev', 'finding.severity'), reason: 'values', matched: 5, total: 5 },
  },
  {
    field_id: 'cf_env',
    name: 'Target Environment',
    required: true,
    state: 'needs_you',
    reason: 'unmapped',
    suggestion: {
      row: row('cf_env', 'finding.environment'),
      reason: 'values',
      matched: 3,
      total: 3,
    },
  },
  {
    field_id: 'description',
    name: 'Description',
    required: true,
    state: 'needs_you',
    reason: 'minimized',
    attr: 'finding.description',
    row_id: 'desc',
    suggestion: {
      row: { ...row('description', ''), source: { kind: 'template', template: 'x' } },
      reason: 'template',
    },
  },
  { field_id: 'cf_team', name: 'Team', required: true, state: 'needs_you', reason: 'unmapped' },
  { field_id: 'summary', name: 'Summary', required: true, state: 'auto', auto: 'title' },
]

function setup() {
  const props = {
    onApply: vi.fn(),
    onApplyAll: vi.fn(),
    onPick: vi.fn(),
    onFixBlocked: vi.fn(),
  }
  render(<NeedsYouChecklist states={states} readOnly={false} {...props} />)
  return props
}

describe('NeedsYouChecklist', () => {
  it('counts only the fields that need the admin, once', () => {
    setup()
    expect(screen.getByRole('heading', { name: '4 fields need you' })).toBeInTheDocument()
    expect(screen.queryByText('Summary')).toBeNull()
  })

  it('offers each fix: accept, accept all, map, and the three data-level fixes', async () => {
    const p = setup()
    await userEvent.click(screen.getByRole('button', { name: 'Accept all 2 suggestions' }))
    expect(p.onApplyAll).toHaveBeenCalledWith(['cf_sev', 'cf_env'])
    await userEvent.click(screen.getAllByRole('button', { name: /^Accept$/ })[0])
    expect(p.onApply).toHaveBeenCalledWith('cf_sev')
    await userEvent.click(screen.getByRole('button', { name: 'Map Team' }))
    expect(p.onPick).toHaveBeenCalledWith('cf_team')
    await userEvent.click(screen.getByRole('button', { name: 'Use the description template' }))
    await userEvent.click(screen.getByRole('button', { name: 'Send more data' }))
    await userEvent.click(screen.getByRole('button', { name: 'Pick another source' }))
    expect(p.onFixBlocked.mock.calls.map((c) => c[1])).toEqual(['template', 'raise', 'other'])
  })

  it('shows nothing when every field is covered', () => {
    const { container } = render(
      <NeedsYouChecklist
        states={[states[4]]}
        readOnly={false}
        onApply={vi.fn()}
        onApplyAll={vi.fn()}
        onPick={vi.fn()}
        onFixBlocked={vi.fn()}
      />
    )
    expect(container).toBeEmptyDOMElement()
  })
})

describe('mappingStatusText', () => {
  const t = (_k: string, f?: string, v?: Record<string, unknown>) =>
    (f ?? '').replace('{v}', String(v?.v ?? ''))
  it('says the state in plain words', () => {
    expect(mappingStatusText({ published_version: 0, draft_version: 1 }, t)).toBe(
      'Draft, not published'
    )
    expect(mappingStatusText({ published_version: 2, draft_version: 0 }, t)).toBe('Published v2')
    expect(mappingStatusText({ published_version: 1, draft_version: 2 }, t)).toBe(
      'Published v1, changes not published'
    )
  })
})
