/**
 * One-click fixes in the problems list: a row whose field is not on the Jira
 * create screen is removed, a required field without a mapping is mapped,
 * from the platform's suggestion when there is one. Suggested rows carry a
 * marker until accepted or changed.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { translate, type Dictionary } from '@/lib/i18n'
import en from '@/lib/i18n/dictionaries/en/ticketMapping.json'
import vi_ from '@/lib/i18n/dictionaries/vi/ticketMapping.json'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const lang = vi.hoisted(() => ({ dict: {} as Record<string, string>, locale: 'en' }))

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    locale: lang.locale,
    t: (key: string, fallback?: string, vars?: Record<string, string | number>) =>
      translate(lang.dict as Dictionary, key, fallback, vars, lang.locale),
  }),
}))
vi.mock('../api/use-ticket-mapping-api', () => ({ mappingApi: {} }))

import { IssueList } from '../components/mapping-editor'
import { FieldMapper } from '../components/field-mapper'
import { withoutIssueRow } from '../lib/mapping-utils'
import type {
  CatalogView,
  FieldMeta,
  MappingSpec,
  ValidationIssue,
} from '../types/ticket-mapping.types'

const unknownField: ValidationIssue = {
  severity: 'error',
  code: 'unknown_field',
  row_id: 'priority',
  field_id: 'priority',
  message: 'field "Priority" (priority) is not on the Finding create screen of SEC',
}
const unmapped: ValidationIssue = {
  severity: 'error',
  code: 'required_unmapped',
  field_id: 'customfield_5',
  message: 'required field "Target Environment" has no mapping',
  params: { name: 'Target Environment' },
}
const other: ValidationIssue = {
  severity: 'warning',
  code: 'minimized',
  row_id: 'x',
  message: 'above the data level',
}

const spec = (): MappingSpec => ({
  minimization: 'summary',
  comments_out: false,
  comments_in: false,
  status: {},
  fields: [
    {
      id: 'priority',
      source: { kind: 'attr', attr: 'finding.severity' },
      target: { field_id: 'priority', schema: { type: 'priority' } },
      direction: 'out',
    },
    {
      id: 'summary',
      source: { kind: 'template', template: '{{ finding.title }}' },
      target: { field_id: 'summary', schema: { type: 'string' } },
      direction: 'out',
    },
  ],
})

describe('problems list fixes', () => {
  it('offers Remove this row and Map this field on the matching problems only', async () => {
    lang.dict = en as Record<string, string>
    lang.locale = 'en'
    const onRemoveRow = vi.fn()
    const onMapField = vi.fn()
    const user = userEvent.setup({ delay: null })
    render(
      <IssueList
        issues={[unknownField, unmapped, other]}
        onRemoveRow={onRemoveRow}
        onMapField={onMapField}
      />
    )
    const remove = screen.getAllByRole('button', { name: 'Remove this row' })
    const map = screen.getAllByRole('button', { name: 'Map this field' })
    expect(remove).toHaveLength(1)
    expect(map).toHaveLength(1)
    await user.click(remove[0])
    expect(onRemoveRow).toHaveBeenCalledWith(unknownField)
    await user.click(map[0])
    expect(onMapField).toHaveBeenCalledWith(unmapped)
  })

  it('shows no fix buttons to a reader who cannot edit', () => {
    lang.dict = en as Record<string, string>
    render(<IssueList issues={[unknownField, unmapped]} />)
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('words the buttons in Vietnamese', () => {
    lang.dict = vi_ as Record<string, string>
    lang.locale = 'vi'
    render(
      <IssueList issues={[unknownField, unmapped]} onRemoveRow={vi.fn()} onMapField={vi.fn()} />
    )
    expect(screen.getByRole('button', { name: 'Xóa dòng này' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Ánh xạ trường này' })).toBeInTheDocument()
    lang.locale = 'en'
  })

  it('Remove this row drops exactly the row the problem names', () => {
    const out = withoutIssueRow(spec(), unknownField)
    expect(out.fields.map((r) => r.id)).toEqual(['summary'])
    // A drift problem names the field, not a row.
    const byField = withoutIssueRow(spec(), {
      severity: 'error',
      code: 'field_removed',
      field_id: 'priority',
      message: 'gone',
    })
    expect(byField.fields.map((r) => r.id)).toEqual(['summary'])
  })
})

const catalog = {
  attributes: [
    {
      path: 'finding.asset_name',
      kind: 'finding',
      type: 'text',
      tier: 'summary',
      inbound: 'never',
    },
    { path: 'finding.title', kind: 'finding', type: 'text', tier: 'title_only', inbound: 'never' },
  ],
  filters: [],
  states: [],
  intents: [],
  presets: [],
  minimizations: [],
  transform_kinds: [],
} as unknown as CatalogView

const fields: FieldMeta[] = [
  {
    id: 'summary',
    name: 'Summary',
    required: true,
    has_default: false,
    schema: { type: 'string' },
  },
  {
    id: 'customfield_5',
    name: 'Target Environment',
    required: true,
    has_default: false,
    schema: { type: 'string' },
  },
]

describe('field mapper', () => {
  it('Map this field without a suggestion connects the next picked attribute to that field', async () => {
    lang.dict = en as Record<string, string>
    const onChange = vi.fn()
    const onTargetDone = vi.fn()
    const user = userEvent.setup({ delay: null })
    render(
      <FieldMapper
        spec={spec()}
        onChange={onChange}
        catalog={catalog}
        fields={fields}
        readOnly={false}
        targetFieldId="customfield_5"
        onTargetDone={onTargetDone}
      />
    )
    expect(screen.getByText(/Map "Target Environment"/)).toBeInTheDocument()
    await user.click(screen.getByRole('option', { name: /finding\.asset_name/ }))
    expect(onTargetDone).toHaveBeenCalled()
    const next = onChange.mock.calls.at(-1)?.[0] as MappingSpec
    const added = next.fields.at(-1)
    expect(added?.target.field_id).toBe('customfield_5')
    expect(added?.source.attr).toBe('finding.asset_name')
  })

  it('marks a suggested row until the admin accepts it', async () => {
    lang.dict = en as Record<string, string>
    const s = spec()
    s.fields.push({
      id: 'suggest-customfield_5',
      source: { kind: 'attr', attr: 'finding.asset_name' },
      target: { field_id: 'customfield_5', name: 'Target Environment', schema: { type: 'string' } },
      direction: 'out',
      suggested: true,
    })
    const onChange = vi.fn()
    const user = userEvent.setup({ delay: null })
    render(
      <FieldMapper
        spec={s}
        onChange={onChange}
        catalog={catalog}
        fields={fields}
        readOnly={false}
      />
    )
    expect(screen.getByText('Suggested')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Accept' }))
    const next = onChange.mock.calls.at(-1)?.[0] as MappingSpec
    expect(next.fields.find((r) => r.id === 'suggest-customfield_5')?.suggested).toBe(false)
  })
})
