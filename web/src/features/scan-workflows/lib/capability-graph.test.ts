import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { enTranslate } from '@/features/scans/lib/translate'
import type { ScanWorkflowStep } from '@/lib/api'
import {
  makeIsValidConnection,
  wouldCreateCycle,
  type ConnectionMessage,
} from '@/components/flow/connection-rules'
import { automationConnectionRule } from '@/features/workflows/lib/automation-graph'
import {
  issueMessagesByStep,
  capabilityForStep,
  checkStepConnection,
  compactEdgeTypes,
  describeEdge,
  edgeFlow,
  EMPTY_TABLE,
  insertAdapterStep,
  issuesForStep,
  stepEdges,
  toCapabilityTable,
  type ScanStageList,
} from './capability-graph'

// A slice of GET /api/v1/scans/stages, as the API serves it.
const served: ScanStageList = {
  max_hops: 3,
  port_types: [
    { type: 'root_domain', label: 'Root domain', carries: ['domain'] },
    { type: 'hostname', label: 'Hostname', carries: ['domain', 'subdomain'] },
    { type: 'ip', label: 'IP address', carries: ['ip_address', 'host'] },
    { type: 'service', label: 'Service (host:port)', carries: ['service/open_port'] },
    { type: 'url', label: 'URL', carries: ['service/http'] },
    { type: 'finding', label: 'Finding', carries: [] },
  ],
  adapters: [
    { from: 'hostname', to: 'url', capability: 'probe.http' },
    { from: 'hostname', to: 'ip', capability: 'resolve.dns' },
  ],
  stages: [
    {
      key: 'discover.subdomains',
      id: 'discover.subdomains@1',
      name: 'Subdomain discovery',
      tier: 'T0',
      available: true,
      in_ports: ['root_domain'],
      out_ports: ['hostname'],
      implementations: [{ tool: 'subfinder', default: true }],
    },
    {
      key: 'probe.http',
      id: 'probe.http@1',
      name: 'HTTP probe',
      tier: 'T1',
      available: true,
      in_ports: ['hostname', 'ip', 'service', 'url'],
      out_ports: ['url', 'ip'],
      implementations: [{ tool: 'httpx', default: true }],
    },
    {
      key: 'crawl.web',
      id: 'crawl.web@1',
      name: 'Web crawl',
      tier: 'T1',
      available: true,
      in_ports: ['url'],
      out_ports: ['url'],
      implementations: [{ tool: 'katana', default: true }],
    },
    {
      key: 'vuln.templates',
      id: 'vuln.templates@1',
      name: 'Vulnerability templates',
      tier: 'T1',
      available: true,
      in_ports: ['url', 'service', 'hostname', 'ip'],
      out_ports: ['finding'],
      implementations: [{ tool: 'nuclei', default: true }],
    },
    {
      key: 'dast.web',
      id: 'dast.web@1',
      name: 'Web application scan',
      tier: 'T2',
      available: true,
      in_ports: ['url'],
      out_ports: ['finding'],
      implementations: [{ tool: 'zap', default: true }],
    },
    {
      key: 'check.tls',
      id: 'check.tls@1',
      name: 'TLS check',
      tier: 'T1',
      available: false,
      in_ports: ['service', 'url'],
      out_ports: ['finding'],
      implementations: [],
    },
  ],
}
const table = toCapabilityTable(served)

function step(
  id: string,
  tool: string,
  depends: string[] = [],
  caps: string[] = []
): ScanWorkflowStep {
  return {
    id,
    step_key: id,
    name: id,
    order: 1,
    ui_position: { x: 0, y: 0 },
    tool,
    capabilities: caps,
    depends_on: depends,
    max_retries: 0,
    retry_delay_seconds: 0,
  }
}

describe('capabilityForStep', () => {
  it('places a step by its tool, then by its capability words', () => {
    expect(capabilityForStep(table, step('a', 'subfinder'))?.key).toBe('discover.subdomains')
    expect(capabilityForStep(table, step('a', '', [], ['crawl.web']))?.key).toBe('crawl.web')
  })
  it('has no contract for a tenant tool or a planned capability', () => {
    expect(capabilityForStep(table, step('a', 'my-scanner', [], ['scan']))).toBeNull()
    expect(capabilityForStep(table, step('a', 'tlsx'))).toBeNull()
  })
})

describe('checkStepConnection', () => {
  const steps = [
    step('subs', 'subfinder'),
    step('crawl', 'katana'),
    step('http', 'httpx'),
    step('custom', 'my-scanner'),
  ]

  it('refuses hostnames into a URL crawler, with a plain reason and the adapter', () => {
    const v = checkStepConnection(table, steps, [], 'subs', 'crawl')
    expect(v.ok).toBe(false)
    if (v.ok) return
    expect(v.reason.text).toContain('crawl takes URL')
    expect(v.reason.text).toContain('subs gives Hostname')
    expect(v.reason.text).toContain('Insert HTTP probe')
    expect(v.adapter).toBe('probe.http')
  })

  it('accepts compatible ports', () => {
    expect(checkStepConnection(table, steps, [], 'subs', 'http').ok).toBe(true)
    expect(checkStepConnection(table, steps, [], 'http', 'crawl').ok).toBe(true)
  })

  it('allows a step without a contract, with a warning that no data passes', () => {
    const v = checkStepConnection(table, steps, [], 'http', 'custom')
    expect(v).toMatchObject({ ok: true })
    expect(v.ok && v.warning && v.warning.text).toContain('passes no data')
  })

  it('refuses a loop', () => {
    const edges = stepEdges([step('subs', 'subfinder'), step('http', 'httpx', ['subs'])])
    const v = checkStepConnection(table, steps, edges, 'http', 'subs')
    expect(v.ok).toBe(false)
  })

  it('never feeds an intrusive (T2) step', () => {
    const v = checkStepConnection(table, [...steps, step('zap', 'zap')], [], 'http', 'zap')
    expect(v.ok).toBe(false)
  })
})

describe('insertAdapterStep', () => {
  it('turns a refused connection into a valid chain', () => {
    const steps = [step('subs', 'subfinder'), step('crawl', 'katana')]
    const next = insertAdapterStep(table, steps, 'subs', 'crawl', 'probe.http')
    expect(next).toHaveLength(3)
    const adapter = next[2]
    // A capability node with any tool, never a pinned tool that may be missing.
    expect(adapter.tool).toBe('')
    expect(adapter.capabilities).toEqual(['probe.http'])
    expect(adapter.step_key).toBe('probe-http')
    expect(adapter.id.startsWith('temp-')).toBe(true)
    expect(adapter.depends_on).toEqual(['subs'])
    const crawl = next.find((s) => s.id === 'crawl')!
    expect(crawl.depends_on).toEqual([adapter.step_key])
    // Every edge of the result is valid.
    const edges = stepEdges(next)
    for (const e of edges) {
      const others = edges.filter((x) => x !== e)
      expect(checkStepConnection(table, next, others, e.source, e.target).ok).toBe(true)
    }
  })

  it('changes nothing for an unknown capability', () => {
    const steps = [step('subs', 'subfinder'), step('crawl', 'katana')]
    expect(insertAdapterStep(table, steps, 'subs', 'crawl', 'nope')).toBe(steps)
  })
})

describe('flow kit', () => {
  it('detects cycles', () => {
    const edges = [
      { source: 'a', target: 'b' },
      { source: 'b', target: 'c' },
    ]
    expect(wouldCreateCycle(edges, 'c', 'a')).toBe(true)
    expect(wouldCreateCycle(edges, 'a', 'c')).toBe(false)
    expect(wouldCreateCycle([], 'a', 'a')).toBe(true)
  })

  it('isValidConnection keeps the last refusal to explain it', () => {
    const rule = makeIsValidConnection((s, t) =>
      s === 'x'
        ? { ok: false, reason: { key: 'k', text: `no ${t}` }, adapter: 'probe.http' }
        : { ok: true }
    )
    expect(rule.isValidConnection({ source: 'x', target: 'y' })).toBe(false)
    expect(rule.lastRefusal()).toMatchObject({ reason: { text: 'no y' }, adapter: 'probe.http' })
    expect(rule.isValidConnection({ source: 'a', target: 'y' })).toBe(true)
    expect(rule.lastRefusal()).toBeNull()
    expect(rule.isValidConnection({ source: null, target: 'y' })).toBe(false)
  })
})

describe('issuesForStep', () => {
  it('collects node issues and edge issues pointing at the step', () => {
    const report = {
      valid: false,
      errors: [
        { code: 'INCOMPATIBLE_PORTS', message: 'm1', from: 'subs', to: 'crawl' },
        { code: 'UNKNOWN_CAPABILITY', message: 'm2', node: 'crawl' },
        { code: 'CYCLE', message: 'm3', node: 'other' },
      ],
      warnings: [],
    }
    expect(issuesForStep(report, 'crawl').map((i) => i.message)).toEqual(['m1', 'm2'])
    expect(issuesForStep(null, 'crawl')).toEqual([])
  })
})

describe('issueMessagesByStep', () => {
  it('groups issues by step with their fix, edge issues by the target', () => {
    expect(
      issueMessagesByStep([
        { code: 'A', node: 'ports', message: 'm1', fix: 'do x' },
        { code: 'B', to: 'crawl', from: 'subs', message: 'm2' },
        { code: 'C', message: 'whole workflow' },
      ])
    ).toEqual({ ports: ['m1. do x'], crawl: ['m2'] })
    expect(issueMessagesByStep(undefined)).toEqual({})
  })
})

describe('edgeFlow', () => {
  it('carries the types the source gives that the target takes, in the source order', () => {
    expect(edgeFlow(table, step('http', 'httpx'), step('vt', 'nuclei'))).toEqual({
      state: 'data',
      types: ['url', 'ip'],
    })
    expect(edgeFlow(table, step('subs', 'subfinder'), step('http', 'httpx'))).toEqual({
      state: 'data',
      types: ['hostname'],
    })
  })
  it('is invalid when no type meets, or the target is intrusive', () => {
    expect(edgeFlow(table, step('subs', 'subfinder'), step('crawl', 'katana'))).toEqual({
      state: 'invalid',
      types: [],
      reason: 'no_match',
    })
    expect(edgeFlow(table, step('crawl', 'katana'), step('dast', 'zap'))).toEqual({
      state: 'invalid',
      types: [],
      reason: 'intrusive',
    })
  })
  it('only orders two steps when one has no typed ports', () => {
    expect(edgeFlow(table, step('custom', 'my-scanner'), step('http', 'httpx'))?.state).toBe(
      'order'
    )
    expect(edgeFlow(table, step('http', 'httpx'), step('custom', 'my-scanner'))?.state).toBe(
      'order'
    )
  })
  it('says nothing before the catalog loads or for an unknown step', () => {
    expect(edgeFlow(EMPTY_TABLE, step('http', 'httpx'), step('vt', 'nuclei'))).toBeNull()
    expect(edgeFlow(table, undefined, step('vt', 'nuclei'))).toBeNull()
  })
  it('agrees with the connection rule: a connection it allows carries data or orders', () => {
    const steps = [
      step('subs', 'subfinder'),
      step('http', 'httpx'),
      step('crawl', 'katana'),
      step('vt', 'nuclei'),
      step('dast', 'zap'),
      step('custom', 'my-scanner'),
    ]
    for (const a of steps) {
      for (const b of steps) {
        if (a.id === b.id) continue
        const allowed = checkStepConnection(table, steps, [], a.id, b.id).ok
        const state = edgeFlow(table, a, b)?.state
        expect(allowed, `${a.id} -> ${b.id}`).toBe(state !== 'invalid')
      }
    }
  })
})

describe('compactEdgeTypes', () => {
  it('writes out two types and counts the rest', () => {
    expect(compactEdgeTypes(['url'])).toEqual({ shown: ['url'], more: 0 })
    expect(compactEdgeTypes(['url', 'ip'])).toEqual({ shown: ['url', 'ip'], more: 0 })
    expect(compactEdgeTypes(['url', 'service', 'hostname', 'ip'])).toEqual({
      shown: ['url', 'service'],
      more: 2,
    })
  })
})

describe('describeEdge', () => {
  const http = { ...step('http', 'httpx'), name: 'HTTP probe' }
  const vt = { ...step('vt', 'nuclei'), name: 'Vulnerability templates' }
  it('labels a data connection with type ids and says it in words', () => {
    const d = describeEdge(table, http, vt, enTranslate)
    expect(d?.label).toBe('url, ip')
    expect(d?.text).toBe('HTTP probe passes URL, IP address to Vulnerability templates')
  })
  it('names the state when nothing passes', () => {
    const crawl = { ...step('crawl', 'katana'), name: 'Web crawl' }
    const subs = { ...step('subs', 'subfinder'), name: 'Subdomain discovery' }
    expect(describeEdge(table, subs, crawl, enTranslate)?.label).toBe('no matching type')
    expect(describeEdge(table, subs, crawl, enTranslate)?.text).toBe(
      'Web crawl takes none of the types Subdomain discovery gives'
    )
    const custom = { ...step('custom', 'my-scanner'), name: 'Custom' }
    expect(describeEdge(table, custom, http, enTranslate)?.label).toBe('order only')
  })
})

// Guard: a connection message is shown through its i18n key. Every message a
// rule gives has the key in the English and Vietnamese catalogs, and the
// English catalog string filled with its variables is the message's own
// English text, so the two never drift.
describe('connection messages are translated', () => {
  const dict = (lang: string, ns: string): Record<string, string> =>
    JSON.parse(
      readFileSync(join(process.cwd(), 'src/lib/i18n/dictionaries', lang, `${ns}.json`), 'utf8')
    )
  const steps = [
    step('subs', 'subfinder'),
    step('crawl', 'katana'),
    step('http', 'httpx'),
    step('custom', 'my-scanner'),
    step('zap', 'zap'),
  ]
  const loopEdges = stepEdges([step('subs', 'subfinder'), step('http', 'httpx', ['subs'])])
  const messages: ConnectionMessage[] = []
  for (const [edges, s, t] of [
    [[], 'subs', 'crawl'],
    [[], 'http', 'custom'],
    [loopEdges, 'http', 'subs'],
    [[], 'http', 'zap'],
    [[], 'nope', 'subs'],
  ] as const) {
    const v = checkStepConnection(table, steps, [...edges], s, t)
    if (!v.ok) messages.push(v.reason)
    else if (v.warning) messages.push(v.warning)
  }
  const noAdapter = { ...table, adapters: [] }
  const v = checkStepConnection(noAdapter, steps, [], 'subs', 'crawl')
  if (!v.ok) messages.push(v.reason)
  const auto = automationConnectionRule(
    [
      { id: 'a', type: 'trigger' },
      { id: 'b', type: 'action' },
    ],
    [{ source: 'a', target: 'b' }]
  )
  for (const [s, t] of [
    ['b', 'a'],
    ['b', 'b'],
  ]) {
    const r = auto(s, t)
    if (!r.ok) messages.push(r.reason)
  }

  it('covers every kind of message', () => {
    expect(new Set(messages.map((m) => m.key)).size).toBe(8)
  })

  it.each(messages.map((m) => [m.key, m] as const))('%s', (_key, m) => {
    const ns = m.key.split('.')[0]
    expect(dict('vi', ns)[m.key], 'missing from the Vietnamese catalog').toBeTruthy()
    expect(dict('en', ns)[m.key], 'missing from the English catalog').toBeTruthy()
    expect(enTranslate(m.key, undefined, m.vars)).toBe(m.text)
  })
})
