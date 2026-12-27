import { describe, expect, it } from 'vitest'

import type { WorkflowEdge, WorkflowNode } from '@/lib/api/workflow-types'
import {
  automationConnectionRule,
  edgeToLastStep,
  fromApiGraph,
  nextNodeKey,
  starterGraph,
  toApiGraph,
  unreachableNodes,
} from '../automation-graph'

const n = (id: string, type: string) => ({ id, type })

describe('starter graph', () => {
  it('is one manual trigger, never a demo graph', () => {
    const g = starterGraph()
    expect(g.nodes).toHaveLength(1)
    expect(g.nodes[0].type).toBe('trigger')
    expect(g.nodes[0].data.config).toEqual({ trigger_type: 'manual' })
    expect(g.edges).toEqual([])
  })

  it('is what an empty stored workflow opens as', () => {
    expect(fromApiGraph([], [])).toEqual(starterGraph())
    expect(fromApiGraph(undefined, undefined)).toEqual(starterGraph())
  })
})

describe('automationConnectionRule', () => {
  const nodes = [n('t', 'trigger'), n('c', 'condition'), n('a', 'action'), n('b', 'action')]
  const edges = [
    { source: 't', target: 'c' },
    { source: 'c', target: 'a' },
    { source: 'a', target: 'b' },
  ]
  const rule = automationConnectionRule(nodes, edges)

  it('refuses an edge into a trigger', () => {
    const v = rule('b', 't')
    expect(v.ok).toBe(false)
  })

  it('refuses a loop and a self edge', () => {
    expect(rule('b', 'c').ok).toBe(false)
    expect(rule('a', 'a').ok).toBe(false)
  })

  it('accepts a forward edge', () => {
    expect(rule('t', 'b').ok).toBe(true)
  })
})

describe('unreachableNodes', () => {
  it('lists the nodes no trigger leads to', () => {
    const nodes = [n('t', 'trigger'), n('a', 'action'), n('x', 'action'), n('y', 'notification')]
    expect(
      unreachableNodes(nodes, [
        { source: 't', target: 'a' },
        { source: 'x', target: 'y' },
      ])
    ).toEqual(['x', 'y'])
  })
})

describe('API conversion', () => {
  it('round-trips keys, condition handles and config', () => {
    const apiNodes: WorkflowNode[] = [
      {
        id: 'n1',
        workflow_id: 'w',
        node_key: 'trigger_1',
        node_type: 'trigger',
        name: 'On resolve',
        ui_position: { x: 1, y: 2 },
        config: { trigger_type: 'finding_status_changed' },
        created_at: '',
      },
      {
        id: 'n2',
        workflow_id: 'w',
        node_key: 'cond',
        node_type: 'condition',
        name: 'Critical?',
        ui_position: { x: 1, y: 100 },
        config: { condition_expr: "finding.severity == 'critical'" },
        created_at: '',
      },
      {
        id: 'n3',
        workflow_id: 'w',
        node_key: 'scan',
        node_type: 'action',
        name: 'Verify',
        ui_position: { x: 1, y: 200 },
        config: { action_type: 'trigger_scan', action_config: { scan_id: 's1' } },
        created_at: '',
      },
    ]
    const apiEdges: WorkflowEdge[] = [
      {
        id: 'e1',
        workflow_id: 'w',
        source_node_key: 'trigger_1',
        target_node_key: 'cond',
        created_at: '',
      },
      {
        id: 'e2',
        workflow_id: 'w',
        source_node_key: 'cond',
        target_node_key: 'scan',
        source_handle: 'yes',
        created_at: '',
      },
    ]
    const g = fromApiGraph(apiNodes, apiEdges)
    const back = toApiGraph(g.nodes, g.edges)
    expect(back.nodes.map((x) => x.node_key)).toEqual(['trigger_1', 'cond', 'scan'])
    expect(back.nodes[2].config).toEqual({
      action_type: 'trigger_scan',
      action_config: { scan_id: 's1' },
    })
    expect(back.edges).toEqual([
      {
        source_node_key: 'trigger_1',
        target_node_key: 'cond',
        source_handle: undefined,
        label: undefined,
      },
      { source_node_key: 'cond', target_node_key: 'scan', source_handle: 'yes', label: undefined },
    ])
  })

  it('gives a new node an unused key', () => {
    const g = starterGraph()
    expect(nextNodeKey(g.nodes, 'trigger')).toBe('trigger_2')
    expect(nextNodeKey(g.nodes, 'action')).toBe('action_2')
  })
})

describe('edgeToLastStep', () => {
  const nodes = [n('t', 'trigger'), n('a', 'action'), n('b', 'action')]

  it('joins a new step to the last step with nothing after it', () => {
    const e = edgeToLastStep(
      [n('t', 'trigger'), n('a', 'action')],
      [{ source: 't', target: 'a' }],
      'c',
      'action'
    )
    expect(e).toMatchObject({ source: 'a', target: 'c' })
    // After b is joined to a, the last open end is b.
    const edges = [
      { source: 't', target: 'a' },
      { source: 'a', target: 'b' },
    ]
    expect(edgeToLastStep(nodes, edges, 'c', 'action')).toMatchObject({ source: 'b', target: 'c' })
  })

  it('joins the first step to the trigger', () => {
    const e = edgeToLastStep([n('t', 'trigger')], [], 'a', 'action')
    expect(e).toMatchObject({ source: 't', target: 'a' })
  })

  it('leaves a new trigger alone: nothing leads into a trigger', () => {
    expect(edgeToLastStep(nodes, [], 't2', 'trigger')).toBeNull()
  })

  it('leaves a step alone when there is no trigger to start from', () => {
    expect(edgeToLastStep([], [], 'a', 'action')).toBeNull()
  })

  it('continues from the Yes branch of a condition, then the No branch', () => {
    const cn = [n('t', 'trigger'), n('c', 'condition')]
    const first = edgeToLastStep(cn, [{ source: 't', target: 'c' }], 'a', 'action')
    expect(first).toMatchObject({ source: 'c', sourceHandle: 'yes', target: 'a' })
    const second = edgeToLastStep(
      [...cn, n('a', 'action')],
      [
        { source: 't', target: 'c' },
        { source: 'c', target: 'a', sourceHandle: 'yes' },
      ],
      'b',
      'action'
    )
    // The last open end is now the new action's own, not the No branch.
    expect(second).toMatchObject({ source: 'a', target: 'b' })
  })
})
