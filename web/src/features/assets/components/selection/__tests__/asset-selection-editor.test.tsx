import * as React from 'react'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

const preview = vi.hoisted(() => ({
  value: { preview: undefined as unknown, pending: false, error: undefined as unknown },
}))
vi.mock('../../../hooks/use-selection-preview', () => ({
  useSelectionPreview: (s: unknown) => (s ? preview.value : { preview: undefined, pending: false }),
}))
vi.mock('../../../hooks/use-asset-tags', () => ({
  useAssetTags: () => ({ tags: ['env:prod', 'team:web'], systemTags: [], isLoading: false }),
}))
vi.mock('../../../hooks/use-asset-technologies', () => ({
  useTechnologyFacets: () => ({ facets: [], isLoading: false }),
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({ registry: { types: [{ type: 'domain', label: 'Domain' }] } }),
}))
vi.mock('@/features/business-units/api/use-business-units', () => ({
  useBusinessUnitNames: () => ({ data: { data: [{ id: 'u1', name: 'Payments' }] } }),
}))
vi.mock('@/features/remediation-hub/api/use-owner-names', () => ({
  useOwnerNames: () => ({ users: [{ id: 'p1', name: 'An' }], groups: [] }),
}))

import type { AssetSelectionDocument } from '../../../lib/asset-selection'
import { AssetSelectionEditor } from '../asset-selection-editor'
import { SelectionLine } from '../selection-line'

// cmdk measures its list; jsdom has neither.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
Element.prototype.scrollIntoView ??= () => {}

const onChange = vi.fn()
function Harness({ initial = null }: { initial?: AssetSelectionDocument | null }) {
  const [value, setValue] = React.useState(initial)
  return (
    <AssetSelectionEditor
      value={value}
      onChange={(v) => {
        onChange(v)
        setValue(v)
      }}
    />
  )
}
const tagRule = (v: string): AssetSelectionDocument => ({
  v: 1,
  filter: { field: 'tag', op: 'in', value: [v] },
})
const add = async (list: RegExp, field: string) => {
  await userEvent.click(screen.getByRole('button', { name: list }))
  await userEvent.click(await screen.findByRole('menuitem', { name: field }))
}
const pick = async (section: string, option: string) => {
  await userEvent.click(within(screen.getByTestId(section)).getByRole('combobox'))
  await userEvent.click(await screen.findByRole('option', { name: option }))
  await userEvent.keyboard('{Escape}')
}

describe('AssetSelectionEditor', () => {
  beforeEach(() => {
    onChange.mockClear()
    preview.value = {
      preview: {
        matched: 124,
        matched_capped: false,
        out_of_scope: 6,
        not_covered: 0,
        limit: 10000,
        over_limit: false,
        sample: [{ id: 'a', name: 'a.example.com', type: 'domain' }],
      },
      pending: false,
      error: undefined,
    }
  })

  it('builds a rule with a condition and an exception, and shows what matches', async () => {
    render(<Harness />)
    expect(screen.queryByTestId('selection-matches')).toBeNull()

    await add(/Add a condition to Assets/, 'Tag (any of)')
    expect(onChange).toHaveBeenLastCalledWith(null)
    await pick('selection-include', 'env:prod')
    expect(onChange).toHaveBeenLastCalledWith(tagRule('env:prod'))

    await add(/Add a condition to Except/, 'Type')
    await pick('selection-except', 'Domain')
    expect(onChange).toHaveBeenLastCalledWith({
      v: 1,
      filter: {
        all: [
          { field: 'tag', op: 'in', value: ['env:prod'] },
          { not: { field: 'type', op: 'in', value: ['domain'] } },
        ],
      },
    })
    const matches = screen.getByTestId('selection-matches')
    expect(matches).toHaveTextContent('124 assets match')
    expect(matches).toHaveTextContent('6 out of scope, left out')
    expect(matches).toHaveTextContent('Checked again at every run')
    expect(matches).toHaveTextContent('Imports can add assets to this selection')
    expect(matches).not.toHaveTextContent('a.example.com')
    await userEvent.click(within(matches).getByRole('button', { name: 'See list' }))
    expect(matches).toHaveTextContent('a.example.com')
  })

  it('takes a tag that is not in the list and refuses text that is no address', async () => {
    render(<Harness />)
    await add(/Add a condition to Assets/, 'Tag (any of)')
    await userEvent.click(within(screen.getByTestId('selection-include')).getByRole('combobox'))
    await userEvent.type(screen.getByPlaceholderText('Search…'), 'env:new')
    await userEvent.click(await screen.findByText('Add env:new'))
    expect(onChange).toHaveBeenLastCalledWith(tagRule('env:new'))
    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getByRole('button', { name: 'Remove Tag (any of)' }))
    expect(onChange).toHaveBeenLastCalledWith(null)

    await add(/Add a condition to Assets/, 'Address range')
    await userEvent.click(within(screen.getByTestId('selection-include')).getByRole('combobox'))
    const box = screen.getByPlaceholderText(/192\.0\.2\.0\/24/)
    await userEvent.type(box, '10.0.0')
    expect(screen.queryByText('Add 10.0.0')).toBeNull()
    await userEvent.type(box, '.0/8')
    await userEvent.click(await screen.findByText('Add 10.0.0.0/8'))
    expect(onChange).toHaveBeenLastCalledWith({
      v: 1,
      filter: { field: 'ip', op: 'in', value: ['10.0.0.0/8'] },
    })
  })

  it('keeps a rule it cannot show until the person starts over', async () => {
    const other: AssetSelectionDocument = {
      v: 1,
      filter: { any: [{ field: 'tag', op: 'in', value: ['x'] }] },
    }
    render(<Harness initial={other} />)
    expect(screen.getByTestId('selection-other-shape')).toBeInTheDocument()
    expect(onChange).not.toHaveBeenCalled()
    await userEvent.click(screen.getByRole('button', { name: 'Start over' }))
    expect(onChange).toHaveBeenLastCalledWith(null)
    expect(screen.getByTestId('selection-editor')).toBeInTheDocument()
  })

  it('says a rule in names, never in ids', () => {
    render(
      <SelectionLine
        selection={{
          v: 1,
          filter: {
            all: [
              { field: 'business_unit', op: 'in', value: ['u1', 'gone'] },
              { not: { field: 'owner', op: 'in', value: ['p1'] } },
            ],
          },
        }}
      />
    )
    expect(
      screen.getByText('Business unit: Payments, Unknown, except Owner: An')
    ).toBeInTheDocument()
    expect(screen.getByTestId('selection-count')).toHaveTextContent('124 assets match')
  })

  it.each([
    [{ matched: 0 }, 'No assets match now'],
    [{ matched: 1 }, '1 asset matches'],
    [{ matched: 20000, matched_capped: true, over_limit: true }, 'More than 20,000 assets match'],
  ])('words %j', (patch, text) => {
    preview.value = {
      ...preview.value,
      preview: { ...(preview.value.preview as object), sample: [], ...patch },
    }
    render(<Harness initial={tagRule('env:prod')} />)
    expect(screen.getByTestId('selection-matches')).toHaveTextContent(text)
  })
})
