import { describe, expect, it } from 'vitest'

import {
  hasSchedule,
  isManagedScan,
  lastRunOf,
  lastRunReason,
  managedScanLabel,
  scanTypeLabel,
  scheduleOn,
} from '../scan-status'
import { getDictionary, translate } from '@/lib/i18n'

describe('hasSchedule / scheduleOn', () => {
  it('a manual scan has no schedule to switch', () => {
    expect(hasSchedule({ schedule_type: 'manual' })).toBe(false)
    expect(hasSchedule({ schedule_type: 'daily' })).toBe(true)
  })

  it('the schedule is on only for an enabled, unpaused scan', () => {
    expect(scheduleOn({ status: 'active' })).toBe(true)
    expect(scheduleOn({ status: 'paused' })).toBe(false)
    expect(scheduleOn({ status: 'disabled' })).toBe(false)
  })
})

describe('lastRunOf', () => {
  it('prefers the API last_run', () => {
    const run = { id: 'r1', status: 'running', created_at: '2026-10-07T04:00:00Z', progress: 42 }
    expect(lastRunOf({ last_run: run, last_run_status: 'completed' })).toBe(run)
  })

  it('falls back to the flat fields of an older API', () => {
    expect(
      lastRunOf({
        last_run_id: 'r2',
        last_run_at: '2026-10-07T04:00:00Z',
        last_run_status: 'failed',
      })
    ).toEqual({ id: 'r2', status: 'failed', created_at: '2026-10-07T04:00:00Z' })
  })

  it('a time without a run is not a run (the old "Last run: today, Runs: 0")', () => {
    expect(lastRunOf({ last_run_at: '2026-10-07T04:17:00Z', last_run_status: 'failed' })).toBe(null)
    expect(lastRunOf({})).toBe(null)
  })
})

describe('lastRunReason', () => {
  it('names the refusal and keeps the message', () => {
    expect(
      lastRunReason({
        id: 'r',
        status: 'blocked',
        created_at: '',
        refusal_code: 'WILDCARD_TARGET',
        error_message: 'Target "*.x" is a pattern',
      })
    ).toBe('Wildcard target not allowed: Target "*.x" is a pattern')
  })

  it('does not repeat a message that only restates the reason, for any known code', () => {
    const run = (refusal_code: string, error_message: string) => ({
      id: 'r',
      status: 'blocked',
      created_at: '',
      refusal_code,
      error_message,
    })
    expect(
      lastRunReason(
        run(
          'ALL_TARGETS_EXCLUDED',
          'Every target of this scan is excluded by scope; nothing to scan.'
        )
      )
    ).toBe('Every target is excluded by your scope rules')
    expect(lastRunReason(run('NO_SENSOR_AVAILABLE', 'No sensor online.'))).toBe('No sensor online')
    expect(lastRunReason(run('NO_TARGETS', 'This scan has no targets.'))).toBe('No targets')
    // More than a restatement is kept.
    expect(
      lastRunReason(
        run('NO_SENSOR_AVAILABLE', 'No sensor online for tools nuclei, httpx in zone dmz')
      )
    ).toBe('No sensor online: No sensor online for tools nuclei, httpx in zone dmz')
  })

  it('shows an unknown code as sent, and escapes control characters', () => {
    expect(
      lastRunReason({ id: 'r', status: 'blocked', created_at: '', refusal_code: 'NEW_CODE' })
    ).toBe('NEW_CODE')
    const reason = lastRunReason({
      id: 'r',
      status: 'failed',
      created_at: '',
      error_message: 'bad‮txt',
    })
    expect(reason).not.toContain('‮')
  })

  it('nothing to say for a run without a reason', () => {
    expect(lastRunReason({ id: 'r', status: 'completed', created_at: '' })).toBeUndefined()
    expect(lastRunReason(null)).toBeUndefined()
  })
})

describe('scanTypeLabel', () => {
  it("shows the workflow's name, not 'Single Scan' on every row", () => {
    expect(scanTypeLabel({ scan_type: 'workflow', scan_workflow_name: 'External recon' })).toEqual({
      label: 'External recon',
      kind: 'workflow',
    })
    expect(scanTypeLabel({ scan_type: 'workflow' })).toEqual({
      label: 'Workflow',
      kind: 'workflow',
    })
  })

  it('shows the tool of a single check', () => {
    expect(scanTypeLabel({ scan_type: 'single', scanner_name: 'nuclei' })).toEqual({
      label: 'nuclei',
      kind: 'single',
    })
    expect(scanTypeLabel({ scan_type: 'single' }).label).toBe('Single check')
  })
})

describe('managed scans', () => {
  it('a platform policy owns a scan with managed_by or the managed owner state', () => {
    expect(isManagedScan({ managed_by: 'coverage' })).toBe(true)
    expect(isManagedScan({ owner_state: 'managed' })).toBe(true)
    expect(isManagedScan({ owner_state: 'ok' })).toBe(false)
    expect(isManagedScan({})).toBe(false)
  })

  it('names what it carries', () => {
    expect(managedScanLabel({ managed_by: 'coverage' })).toBe('Automatic coverage')
    expect(managedScanLabel({ managed_by: 'enrichment' })).toBe('Automatic enrichment')
  })
})

describe('lastRunReason in Vietnamese', () => {
  const viT = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
    translate(getDictionary('vi'), key, fallback, vars)
  const blocked = {
    id: 'r',
    status: 'blocked' as const,
    created_at: '',
    refusal_code: 'NO_RUNNABLE_STEPS',
    error_message:
      'No step of workflow "Web" can run here, so nothing was started. Missing: Probe (no tool).',
  }

  it('words a known refusal from the catalog, without the English server sentence', () => {
    const reason = lastRunReason(blocked, viT, 'vi')
    expect(reason).toBe('Không bước nào của quy trình chạy được ở đây')
    expect(reason).not.toMatch(/No step|nothing was started/)
  })

  it('keeps the English detail for an English reader', () => {
    expect(lastRunReason(blocked, undefined, 'en')).toMatch(/Missing: Probe/)
  })

  it('shows a message with no known code as sent (a sensor or tool text)', () => {
    expect(
      lastRunReason(
        { id: 'r', status: 'failed', created_at: '', error_message: 'exit 2' },
        viT,
        'vi'
      )
    ).toBe('exit 2')
  })
})
