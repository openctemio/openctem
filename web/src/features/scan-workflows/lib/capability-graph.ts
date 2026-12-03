/**
 * The scan workflow builder's view of the capability catalog
 * (GET /api/v1/scans/stages): which ports a step has, whether two steps may
 * be connected, and the adapter step that would connect them.
 *
 * Affordance only: these lookups read the served table and never decide
 * more than the API does. Every save is validated by the API
 * (stage.ValidateGraph), and POST /workflows/verify reports the same
 * issues while editing.
 */

import type { components } from '@/lib/api/generated/api.types'
import {
  type ConnectionVerdict,
  type FlowEdgeLike,
  wouldCreateCycle,
} from '@/components/flow/connection-rules'
import type { ScanWorkflowStep } from '@/lib/api'
import { generateTempStepId } from '@/lib/utils'
import type { TranslateVars } from '@/lib/i18n'
import { stepKeyBase, uniqueStepKey } from './step-keys'

type S = components['schemas']
export type ScanStageList = S['internal_infra_http_handler.ScanStageListResponse']
export type GraphValidation = S['internal_infra_http_handler.ScanWorkflowGraphValidationResponse']
export type GraphIssue = S['internal_infra_http_handler.ScanWorkflowGraphIssueResponse']

/** One standard param of a capability contract. */
export interface CapabilityParam {
  name: string
  type: 'string' | 'string_list' | 'integer' | 'boolean' | 'port_list'
  description: string
  enum: string[]
  min?: number
  max?: number
}

/** One capability as the builder uses it. */
export interface Capability {
  key: string
  id: string
  name: string
  tier: string
  available: boolean
  crossCutting: boolean
  inPorts: string[]
  outPorts: string[]
  tools: string[]
  defaultTool: string
  params: CapabilityParam[]
  /** Standard param name -> tool config key, per tool. */
  toolParams: Record<string, Record<string, string>>
}

export interface Adapter {
  from: string
  to: string
  capability: string
}

export interface CapabilityTable {
  capabilities: Capability[]
  adapters: Adapter[]
  portLabels: Record<string, string>
}

export const EMPTY_TABLE: CapabilityTable = { capabilities: [], adapters: [], portLabels: {} }

/** Normalizes the served catalog (every generated field is optional). */
export function toCapabilityTable(list: ScanStageList | undefined): CapabilityTable {
  if (!list) return EMPTY_TABLE
  const capabilities: Capability[] = (list.stages ?? []).map((s) => {
    const impls = s.implementations ?? []
    const tools = impls.map((i) => i.tool ?? '').filter(Boolean)
    return {
      key: s.key ?? '',
      id: s.id ?? s.key ?? '',
      name: s.name ?? s.key ?? '',
      tier: s.tier ?? 'T1',
      available: s.available ?? tools.length > 0,
      crossCutting: s.cross_cutting ?? false,
      inPorts: s.in_ports ?? [],
      outPorts: s.out_ports ?? [],
      tools,
      defaultTool: impls.find((i) => i.default)?.tool ?? tools[0] ?? '',
      params: (s.params ?? []).map((p) => ({
        name: p.name ?? '',
        type: p.type ?? 'string',
        description: p.description ?? '',
        enum: p.enum ?? [],
        min: p.min,
        max: p.max,
      })),
      toolParams: Object.fromEntries(impls.map((i) => [i.tool ?? '', i.params ?? {}])),
    }
  })
  const adapters: Adapter[] = (list.adapters ?? []).map((a) => ({
    from: a.from ?? '',
    to: a.to ?? '',
    capability: a.capability ?? '',
  }))
  const portLabels: Record<string, string> = {}
  for (const p of list.port_types ?? []) {
    if (p.type) portLabels[p.type] = p.label ?? p.type
  }
  return { capabilities, adapters, portLabels }
}

/**
 * The capability a step runs, as the API places it: its tool when the tool
 * implements exactly one routed capability, else the capability its words
 * name. Null for a step the catalog cannot place (a tenant tool): such a
 * step has no ports and takes no data from its predecessors.
 */
export function capabilityForStep(
  table: CapabilityTable,
  step: Pick<ScanWorkflowStep, 'tool' | 'capabilities'>
): Capability | null {
  const words = (step.capabilities ?? []).map((c) => c.toLowerCase().trim())
  const byWord = table.capabilities.find((c) => words.includes(c.key))
  const tool = (step.tool ?? '').toLowerCase().trim()
  if (tool) {
    const routed = table.capabilities.filter((c) => c.available && c.tools.includes(tool))
    if (routed.length === 1) return routed[0]
    if (byWord && byWord.tools.includes(tool)) return byWord
    return null
  }
  return byWord ?? null
}

function adapterBetween(
  table: CapabilityTable,
  from: Capability,
  to: Capability
): Capability | null {
  for (const out of from.outPorts) {
    for (const inp of to.inPorts) {
      const a = table.adapters.find((x) => x.from === out && x.to === inp)
      const cap = a && table.capabilities.find((c) => c.key === a.capability)
      if (cap) return cap
    }
  }
  return null
}

function portList(table: CapabilityTable, ports: string[]): string {
  return ports.map((p) => table.portLabels[p] ?? p).join(', ')
}

/**
 * Whether source → target may be wired: no cycle, and the source gives a
 * port type the target takes. A step without a contract can be wired (it
 * only orders the two) with a warning. A refusal names the adapter step
 * that would connect the two when the catalog has one.
 */
export function checkStepConnection(
  table: CapabilityTable,
  steps: ScanWorkflowStep[],
  edges: FlowEdgeLike[],
  sourceId: string,
  targetId: string
): ConnectionVerdict {
  const source = steps.find((s) => s.id === sourceId)
  const target = steps.find((s) => s.id === targetId)
  if (!source || !target) {
    return {
      ok: false,
      reason: {
        key: 'scans.workflowForm.connect.twoSteps',
        text: 'Connect two steps of this workflow.',
      },
    }
  }
  if (wouldCreateCycle(edges, sourceId, targetId)) {
    return {
      ok: false,
      reason: {
        key: 'scans.workflowForm.connect.loop',
        text: `${target.name} already runs before ${source.name}: this connection would make a loop.`,
        vars: { target: target.name, source: source.name },
      },
    }
  }
  const from = capabilityForStep(table, source)
  const to = capabilityForStep(table, target)
  if (!from || !to) {
    const opaque = !from ? source : target
    return {
      ok: true,
      warning: {
        key: 'scans.workflowForm.connect.untyped',
        text: `${opaque.name} has no typed ports: the connection only orders the two steps and passes no data.`,
        vars: { step: opaque.name },
      },
    }
  }
  if (to.tier === 'T2') {
    return {
      ok: false,
      reason: {
        key: 'scans.workflowForm.connect.intrusive',
        text: `${to.name} is intrusive (T2): it runs only on the scan's own targets and is never fed by another step.`,
        vars: { step: to.name },
      },
    }
  }
  if (from.outPorts.some((p) => to.inPorts.includes(p))) return { ok: true }
  const adapter = adapterBetween(table, from, to)
  const vars = {
    target: target.name,
    takes: portList(table, to.inPorts),
    source: source.name,
    gives: portList(table, from.outPorts),
  }
  const base = `${vars.target} takes ${vars.takes}, but ${vars.source} gives ${vars.gives}.`
  if (adapter) {
    return {
      ok: false,
      reason: {
        key: 'scans.workflowForm.connect.mismatchAdapter',
        text: `${base} Insert ${adapter.name} between them.`,
        vars: { ...vars, adapter: adapter.name },
      },
      adapter: adapter.key,
    }
  }
  return {
    ok: false,
    reason: { key: 'scans.workflowForm.connect.mismatch', text: base, vars },
  }
}

/**
 * What one connection between two steps carries, by the same rule the API
 * applies on save (stage.ValidateGraph): the port types the source gives
 * that the target takes. "order" when either step has no typed ports (the
 * connection only orders the two); "invalid" when no type meets or the
 * target is intrusive (T2) and never fed by another step. Null while the
 * catalog is not loaded or a step is unknown.
 */
export type EdgeFlow =
  | { state: 'data'; types: string[] }
  | { state: 'order'; types: [] }
  | { state: 'invalid'; types: []; reason: 'no_match' | 'intrusive' }

export function edgeFlow(
  table: CapabilityTable,
  source: Pick<ScanWorkflowStep, 'tool' | 'capabilities'> | undefined,
  target: Pick<ScanWorkflowStep, 'tool' | 'capabilities'> | undefined
): EdgeFlow | null {
  if (!source || !target || table.capabilities.length === 0) return null
  const from = capabilityForStep(table, source)
  const to = capabilityForStep(table, target)
  if (!from || !to) return { state: 'order', types: [] }
  if (to.tier === 'T2') return { state: 'invalid', types: [], reason: 'intrusive' }
  const types = from.outPorts.filter((p) => to.inPorts.includes(p))
  if (types.length === 0) return { state: 'invalid', types: [], reason: 'no_match' }
  return { state: 'data', types }
}

/** How many type names an edge label writes out before "+n". */
export const EDGE_LABEL_MAX_TYPES = 2

/**
 * The short label of a connection that carries data: the first type ids
 * (as the node chips write them) and how many more ("url · ip +1").
 */
export function compactEdgeTypes(
  types: string[],
  max = EDGE_LABEL_MAX_TYPES
): { shown: string[]; more: number } {
  return { shown: types.slice(0, max), more: Math.max(0, types.length - max) }
}

type Translate = (key: string, fallback?: string, vars?: TranslateVars) => string

/** A port type's display name: the catalog entry, else the served label. */
export function portTypeLabel(table: CapabilityTable, type: string, t: Translate): string {
  return t(`workflowStages.portType.${type}`, table.portLabels[type] ?? type)
}

/** A connection as the canvas draws it: its flow, short label and full text. */
export interface EdgeDescription {
  flow: EdgeFlow
  /** Short label on the line (type ids, "+n", or the state). */
  label: string
  /** The full sentence: accessible name and tooltip. */
  text: string
}

/**
 * Describes source → target for the canvas, or null when there is nothing
 * to say yet (catalog loading, unknown step).
 */
export function describeEdge(
  table: CapabilityTable,
  source: Pick<ScanWorkflowStep, 'tool' | 'capabilities' | 'name'> | undefined,
  target: Pick<ScanWorkflowStep, 'tool' | 'capabilities' | 'name'> | undefined,
  t: Translate
): EdgeDescription | null {
  const flow = edgeFlow(table, source, target)
  if (!flow || !source || !target) return null
  const names = { from: source.name, to: target.name }
  switch (flow.state) {
    case 'data': {
      const { shown, more } = compactEdgeTypes(flow.types)
      const label =
        shown.join(', ') +
        (more > 0 ? ` ${t('workflowStages.edge.more', '+{n}', { n: more })}` : '')
      const types = flow.types.map((p) => portTypeLabel(table, p, t)).join(', ')
      return {
        flow,
        label,
        text: t('workflowStages.edge.passes', '{from} passes {types} to {to}', {
          ...names,
          types,
        }),
      }
    }
    case 'order':
      return {
        flow,
        label: t('workflowStages.edge.orderOnly', 'order only'),
        text: t(
          'workflowStages.edge.orderOnlyText',
          '{to} runs after {from}; no data passes between them',
          names
        ),
      }
    case 'invalid':
      return flow.reason === 'intrusive'
        ? {
            flow,
            label: t('workflowStages.edge.intrusive', 'not fed: intrusive'),
            text: t(
              'workflowStages.edge.intrusiveText',
              '{to} is intrusive: it runs only on the scan targets and is never fed by {from}',
              names
            ),
          }
        : {
            flow,
            label: t('workflowStages.edge.noMatch', 'no matching type'),
            text: t(
              'workflowStages.edge.noMatchText',
              '{to} takes none of the types {from} gives',
              names
            ),
          }
  }
}

/** Edges between steps (dependencies), as source/target step ids. */
export function stepEdges(steps: ScanWorkflowStep[]): FlowEdgeLike[] {
  const byKey = new Map(steps.map((s) => [s.step_key, s.id]))
  const edges: FlowEdgeLike[] = []
  for (const s of steps) {
    for (const dep of s.depends_on ?? []) {
      const src = byKey.get(dep)
      if (src) edges.push({ source: src, target: s.id })
    }
  }
  return edges
}

/**
 * Inserts the adapter capability between source and target: a new step
 * (the capability's default tool) that depends on source, and target
 * depends on the new step instead of source.
 */
export function insertAdapterStep(
  table: CapabilityTable,
  steps: ScanWorkflowStep[],
  sourceId: string,
  targetId: string,
  capabilityKey: string
): ScanWorkflowStep[] {
  const cap = table.capabilities.find((c) => c.key === capabilityKey)
  const source = steps.find((s) => s.id === sourceId)
  const target = steps.find((s) => s.id === targetId)
  if (!cap || !source || !target) return steps
  const key = uniqueStepKey(
    stepKeyBase(cap.key),
    steps.map((s) => s.step_key)
  )
  const sp = source.ui_position ?? { x: 0, y: 0 }
  const tp = target.ui_position ?? { x: sp.x + 400, y: sp.y }
  const adapter: ScanWorkflowStep = {
    id: generateTempStepId(),
    step_key: key,
    name: cap.name,
    description: '',
    order: steps.length + 1,
    node_type: 'scanner',
    // Any tool that implements the capability (the default first): an
    // adapter never pins a tool that may not be installed.
    tool: '',
    capabilities: [cap.key],
    prefer_tools: [],
    timeout_seconds: 3600,
    depends_on: [source.step_key],
    ui_position: { x: (sp.x + tp.x) / 2, y: (sp.y + tp.y) / 2 + 120 },
    max_retries: 0,
    retry_delay_seconds: 0,
  }
  return [
    ...steps.map((s) =>
      s.id === targetId
        ? {
            ...s,
            depends_on: [...(s.depends_on ?? []).filter((d) => d !== source.step_key), key],
          }
        : s
    ),
    adapter,
  ]
}

/** Issues of a graph check that point at one step (by step key). */
export function issuesForStep(report: GraphValidation | null, stepKey: string): GraphIssue[] {
  if (!report) return []
  return (report.errors ?? []).filter((e) => e.node === stepKey || e.to === stepKey)
}

/** Warnings of a graph check that point at one step (by step key). */
export function warningsForStep(report: GraphValidation | null, stepKey: string): GraphIssue[] {
  if (!report) return []
  return (report.warnings ?? []).filter((e) => e.node === stepKey || e.to === stepKey)
}

/** Issue text by step key: the message, then how to fix it. */
export function issueMessagesByStep(issues: GraphIssue[] | undefined): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const e of issues ?? []) {
    const key = e.node || e.to
    if (!key || !e.message) continue
    ;(out[key] ??= []).push(e.fix ? `${e.message}. ${e.fix}` : e.message)
  }
  return out
}
