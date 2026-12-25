import { describe, expect, it } from 'vitest'
import {
  allowedDirections,
  defaultTransform,
  layoutWorkflow,
  rowFor,
  shapeOf,
  sortFieldsByState,
  workflowEdges,
} from '../lib/mapping-utils'
import { renderSample } from '../lib/template-sample'
import type { CatalogAttribute, FieldMeta, FieldState } from '../types/ticket-mapping.types'

const sev: CatalogAttribute = {
  path: 'finding.severity',
  kind: 'finding',
  type: 'enum',
  tier: 'title_only',
  inbound: 'never',
  enum: ['high'],
}
const assignee: CatalogAttribute = {
  path: 'finding.assignee',
  kind: 'finding',
  type: 'user',
  tier: 'summary',
  inbound: 'assign',
}
const cves: CatalogAttribute = {
  path: 'finding.cve_ids',
  kind: 'finding',
  type: 'list',
  tier: 'summary',
  inbound: 'never',
}
const title: CatalogAttribute = {
  path: 'finding.title',
  kind: 'finding',
  type: 'text',
  tier: 'title_only',
  inbound: 'never',
}

const priority: FieldMeta = {
  id: 'priority',
  name: 'Priority',
  required: false,
  has_default: true,
  schema: { type: 'priority' },
}
const labels: FieldMeta = {
  id: 'labels',
  name: 'Labels',
  required: false,
  has_default: false,
  schema: { type: 'array', items: 'string' },
}
const userField: FieldMeta = {
  id: 'assignee',
  name: 'Assignee',
  required: false,
  has_default: false,
  schema: { type: 'user' },
}
const text: FieldMeta = {
  id: 'customfield_2',
  name: 'CVE',
  required: false,
  has_default: false,
  schema: { type: 'string' },
}

describe('mapping-utils', () => {
  it('classifies field shapes like the API', () => {
    expect(shapeOf(priority.schema)).toBe('option')
    expect(shapeOf(labels.schema)).toBe('labels')
    expect(shapeOf({ type: 'array', items: 'option' })).toBe('options')
    expect(shapeOf({ type: 'datetime' })).toBe('date')
    expect(shapeOf({ type: 'team' })).toBe('other')
  })

  it('locks attributes that can never flow in, and templates', () => {
    expect(allowedDirections(rowFor(sev, priority), sev)).toEqual(['out'])
    expect(allowedDirections(rowFor(assignee, userField), assignee)).toEqual(['out', 'in', 'both'])
    const tpl = {
      ...rowFor(title, text),
      source: { kind: 'template' as const, template: '{{ finding.title }}' },
    }
    expect(allowedDirections(tpl, assignee)).toEqual(['out'])
  })

  it('picks a default transform for the field shape', () => {
    expect(defaultTransform(sev, priority)).toBe('value_map')
    expect(defaultTransform(assignee, userField)).toBe('user')
    expect(defaultTransform(cves, labels)).toBe('list')
    expect(defaultTransform(cves, text)).toBe('join')
  })

  it('orders fields: needs you, mapped, automatic, optional', () => {
    const f = (id: string): FieldMeta => ({ ...text, id, name: id })
    const states = new Map<string, FieldState>([
      ['a', { field_id: 'a', name: 'a', required: false, state: 'optional' }],
      ['b', { field_id: 'b', name: 'b', required: true, state: 'mapped', source: 'finding.title' }],
      ['c', { field_id: 'c', name: 'c', required: true, state: 'needs_you', reason: 'unmapped' }],
      ['d', { field_id: 'd', name: 'd', required: true, state: 'auto', auto: 'project' }],
      ['e', { field_id: 'e', name: 'e', required: true, state: 'needs_you', reason: 'minimized' }],
    ])
    expect(
      sortFieldsByState([f('a'), f('b'), f('c'), f('d'), f('e'), f('x')], states).map((x) => x.id)
    ).toEqual(['c', 'e', 'b', 'd', 'a', 'x'])
  })

  it('lays the workflow out by category and splits global transitions', () => {
    const wf = {
      statuses: [
        { id: '1', name: 'To Do', category: 'new' },
        { id: '3', name: 'In Progress', category: 'indeterminate' },
        { id: '10', name: 'Done', category: 'done' },
        { id: '4', name: 'Review', category: 'indeterminate' },
      ],
      transitions: [
        { id: '11', name: 'Start', from: ['1'], to: '3' },
        { id: '99', name: 'Close', to: '10' },
      ],
    }
    const nodes = layoutWorkflow(wf, 100, 10)
    expect(nodes.find((n) => n.status.id === '1')).toMatchObject({ x: 0, y: 0 })
    expect(nodes.find((n) => n.status.id === '4')).toMatchObject({ x: 100, y: 10 })
    expect(nodes.find((n) => n.status.id === '10')).toMatchObject({ x: 200 })
    const { edges, global } = workflowEdges(wf)
    expect(edges).toEqual([{ from: '1', to: '3', name: 'Start' }])
    expect(global).toEqual([{ to: '10', name: 'Close' }])
  })
})

describe('template sample render', () => {
  const attrs = [sev, cves, title]
  const filters = ['join', 'truncate', 'date', 'default', 'upper', 'lower', 'first', 'count']
  it('renders paths with filters', () => {
    const r = renderSample(
      '[{{ finding.severity | upper }}] {{ finding.title | truncate:5 }} {{ finding.cve_ids | count }}',
      attrs,
      filters
    )
    expect(r.errors).toEqual([])
    expect(r.text).toBe('[HIGH] SQL … 1')
  })
  it('puts a data flow on lines of its own', () => {
    const flow: CatalogAttribute = { ...title, path: 'finding.data_flow', tier: 'summary' }
    const r = renderSample(
      'At: x{{ finding.data_flow | prefix:"\\n" }}',
      [flow],
      [...filters, 'prefix']
    )
    expect(r.errors).toEqual([])
    expect(r.text).toContain('At: x\nData flow:\n1. source, src/routes.js:12')
  })
  it('reports unknown paths and filters', () => {
    const r = renderSample('{{ finding.secret }} {{ finding.title | exec }}', attrs, filters)
    expect(r.errors).toEqual(['finding.secret', 'exec'])
  })
})
