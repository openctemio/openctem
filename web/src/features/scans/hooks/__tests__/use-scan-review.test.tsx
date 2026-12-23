import { describe, expect, it, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

let scopeResults: { target: string; allowed: boolean }[] = []
vi.mock('@/features/scope', () => ({
  useScopeCheck: () => ({
    available: true,
    results: scopeResults,
    isLoading: false,
    error: null,
    recheck: vi.fn(),
  }),
}))
let wfData: unknown = undefined
vi.mock('../../components/new-scan/workflow-preview', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../components/new-scan/workflow-preview')>()
  return {
    ...real,
    // The hook hands the preview over as a run would go (asRunPreview).
    useWorkflowPreview: () => ({
      data: wfData
        ? real.asRunPreview(wfData as Parameters<typeof real.asRunPreview>[0])
        : undefined,
      error: null,
      isLoading: false,
      ready: true,
    }),
  }
})
vi.mock('@/hooks/use-debounce', () => ({ useDebounce: (v: unknown) => v }))

import { useScanReview } from '../use-scan-review'
import { DEFAULT_NEW_SCAN, type NewScanFormData } from '../../types'
import { formDataToCreateRequest } from '../../lib/scan-form'

const form = (over: Partial<NewScanFormData> = {}): NewScanFormData => ({
  ...DEFAULT_NEW_SCAN,
  name: 'Weekly',
  scannerName: 'nuclei',
  targets: { ...DEFAULT_NEW_SCAN.targets, customTargets: ['a.example.com', 'b.example.com'] },
  ...over,
})
const review = (f: NewScanFormData) =>
  renderHook(() => useScanReview(f, { scan_workflow_id: 'w1' }, true)).result.current

describe('useScanReview', () => {
  beforeEach(() => {
    scopeResults = []
    wfData = undefined
  })

  it('has no blocker when the form is complete and every target is in scope', () => {
    scopeResults = [
      { target: 'a.example.com', allowed: true },
      { target: 'b.example.com', allowed: true },
    ]
    expect(review(form()).blockers).toEqual([])
  })

  it('blocks on a refused target (create refuses the whole request) and names it', () => {
    scopeResults = [
      { target: 'a.example.com', allowed: true },
      { target: 'b.example.com', allowed: false },
    ]
    const r = review(form())
    expect(r.refused).toEqual(['b.example.com'])
    expect(r.blockers[0]).toMatch(/1 target may not be scanned/)
    // Only the refusal blocks: the allowed one may start with the rest skipped.
    expect(r.otherBlockers).toEqual([])
    expect(r.allowedCount).toBe(1)
  })

  it('does not offer skipping when something else blocks too', () => {
    scopeResults = [
      { target: 'a.example.com', allowed: true },
      { target: 'b.example.com', allowed: false },
    ]
    const r = review(form({ name: '' }))
    expect(r.otherBlockers).toContain('Please enter a scan name')
  })

  it('blocks on the form problems and on a blocking workflow step', () => {
    wfData = { blocking: true, nodes: [{ blocking: { message: 'no sensor runs httpx' } }] }
    const r = review(form({ name: '', mode: 'workflow', workflowId: 'w1' }))
    expect(r.blockers).toContain('Please enter a scan name')
    expect(r.blockers).toContain('The workflow would not start: no sensor runs httpx')
  })

  // A scan runs what is supported (owner rule): a step that no tool or sensor
  // here runs is skipped by the run, required or optional, so it never keeps
  // a scan from being created, whether it runs now or later.
  it('warns, never blocks, when a workflow step has no tool or sensor', () => {
    wfData = {
      blocking: true,
      nodes: [
        {
          blocking: { code: 'NO_SENSOR_FOR_TOOL', message: 'none is online now' },
          availability: { status: 'offline_only' },
        },
        { name: 'probe', tool: 'httpx' },
      ],
    }
    for (const schedule of [
      DEFAULT_NEW_SCAN.schedule,
      { ...DEFAULT_NEW_SCAN.schedule, runImmediately: false, saveOnly: true },
    ]) {
      const r = review(form({ mode: 'workflow', workflowId: 'w1', schedule }))
      expect(r.blockers).toEqual([])
      expect(r.warnings).toContain('1 step is skipped (none is online now); the other steps run.')
    }
  })

  it('still saves a workflow in which no step can run, and says its start waits', () => {
    wfData = {
      blocking: true,
      nodes: [{ blocking: { code: 'NO_MATCHING_TOOL', message: 'no tool provides portscan' } }],
    }
    const r = review(form({ mode: 'workflow', workflowId: 'w1' }))
    expect(r.blockers).toEqual([])
    expect(r.warnings.join(' ')).toMatch(/^No step can run here yet \(no tool provides portscan\)/)
  })

  it('still blocks what a run cannot get past: targets that cannot be resolved', () => {
    wfData = { blocking: true, nodes: [], targets: { error: { message: 'no zone' } } }
    const r = review(form({ mode: 'workflow', workflowId: 'w1' }))
    expect(r.blockers).toContain('The workflow would not start: no zone')
  })

  it('warns about targets waiting for their windows and about groups resolved at run time', () => {
    wfData = {
      blocking: false,
      targets: { windows: { waiting_count: 2, never_count: 0, waiting: [], never: [] } },
    }
    const r = review(
      form({
        mode: 'workflow',
        workflowId: 'w1',
        targets: { ...DEFAULT_NEW_SCAN.targets, assetGroupIds: ['g1'] },
      })
    )
    expect(r.warnings.join(' ')).toMatch(/2 targets wait for their scan windows/)
    expect(r.warnings.join(' ')).toMatch(/resolved when the scan runs/)
    expect(r.blockers).toEqual([])
  })

  // Windows decide when a scan runs, never whether it can be saved (owner
  // rule: a scan can always be created). The run is what is refused, so the
  // review warns, counts the targets, and the wizard saves without running.
  it('says a rule is checked at every run, and speaks of groups only when there is one', () => {
    const selection = { v: 1 as const, filter: { field: 'tag', op: 'in', value: ['e2e'] } }
    const ruleText = 'Each run checks the scope of the assets it finds.'
    const only = review(
      form({ targets: { ...DEFAULT_NEW_SCAN.targets, selection } as NewScanFormData['targets'] })
    )
    expect(only.warnings).toEqual([ruleText])
    const both = review(
      form({
        targets: {
          ...DEFAULT_NEW_SCAN.targets,
          assetGroupIds: ['g1'],
          selection,
        } as NewScanFormData['targets'],
      })
    )
    expect(both.warnings).toHaveLength(2)
    expect(both.warnings.join(' ')).toMatch(/Asset group members/)
  })

  it('warns, never blocks, when targets have windows that never open (workflow and single check)', () => {
    wfData = {
      blocking: false,
      targets: { windows: { waiting_count: 0, never_count: 1, waiting: [], never: [] } },
    }
    const r = review(form({ mode: 'workflow', workflowId: 'w1' }))
    expect(r.blockers).toEqual([])
    expect(r.neverCount).toBe(1)
    expect(r.warnings.join(' ')).toMatch(/1 target has scan windows that never open/)

    wfData = undefined
    const single = renderHook(() => useScanReview(form(), { scan_workflow_id: '' }, true, 2)).result
      .current
    expect(single.blockers).toEqual([])
    expect(single.neverCount).toBe(2)
    expect(single.warnings.join(' ')).toMatch(/2 targets have scan windows that never open/)
  })

  // UX-078: the server's workflow preview answers such targets with the
  // trigger's refusal (SCAN_WINDOW_NEVER_OPENS) as its targets error; that is
  // the run being refused, not the scan, so it must not block saving.
  it('does not block a workflow scan on the never-opening windows refusal of its preview', () => {
    wfData = {
      blocking: true,
      nodes: [],
      targets: {
        error: { code: 'SCAN_WINDOW_NEVER_OPENS', message: 'scan windows never open' },
        windows: { waiting_count: 0, never_count: 1, waiting: [], never: [] },
      },
    }
    const r = review(form({ mode: 'workflow', workflowId: 'w1' }))
    expect(r.blockers).toEqual([])
    expect(r.neverCount).toBe(1)
  })
})

describe('save without running', () => {
  it('creates a manual scan with no schedule fields', () => {
    const req = formDataToCreateRequest(
      form({
        schedule: { ...DEFAULT_NEW_SCAN.schedule, runImmediately: false, saveOnly: true },
      })
    )
    expect(req.schedule_type).toBe('manual')
    expect(req.timezone).toBeUndefined()
    expect(req.schedule_time).toBeUndefined()
  })
})
