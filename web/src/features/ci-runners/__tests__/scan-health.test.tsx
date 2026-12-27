import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import en from '@/lib/i18n/dictionaries/en/scans.json'
import vi from '@/lib/i18n/dictionaries/vi/scans.json'
import { HealthLines } from '../components/ci-pipeline-cells'
import {
  SCAN_PROBLEM_REASON_HELP,
  SCAN_PROBLEM_STATE_LABEL,
  healthReasonSummary,
  outdatedRunnerText,
  pipelineHealthLines,
  runScanLines,
  scanProblemText,
  scanReasonKey,
} from '../lib/scan-health'

const catalog =
  (dict: Record<string, string>) =>
  (key: string, fallback: string, vars?: Record<string, string | number>) =>
    Object.entries({ product: 'OpenCTEM', ...vars }).reduce(
      (s, [k, v]) => s.split(`{${k}}`).join(String(v)),
      dict[key] ?? fallback
    )
const t = catalog(en as Record<string, string>)
const tVi = catalog(vi as Record<string, string>)

describe('scan problem sentences', () => {
  it('names the scanner, what happened and the fix for each reason word', () => {
    expect(
      scanProblemText({ name: 'sca', tool: 'trivy', state: 'failed', reason: 'timeout' }, t)
    ).toBe(
      'Scanner sca (trivy) failed: the scanner ran out of time. Raise the job timeout or narrow what it scans (paths, excluded folders).'
    )
    expect(
      scanProblemText({ name: 'sast', tool: 'semgrep', state: 'failed', reason: 'scan_failed' }, t)
    ).toContain('a wrong scanner setting, for example, shows there')
    expect(
      scanProblemText({ name: 'sca', tool: 'trivy', state: 'failed', reason: 'tool_missing' }, t)
    ).toBe(
      'Scanner sca (trivy) failed: its tool is not installed on the runner. Use the image for this capability from the Pipeline snippet, or install the tool in your own image.'
    )
    expect(
      scanProblemText({ name: 'sca', tool: 'trivy', state: 'failed', reason: 'tool_missing' }, tVi)
    ).toContain('công cụ của nó chưa được cài trên trình chạy')
    expect(scanProblemText({ name: 'secrets', state: 'not_uploaded', reason: 'http_413' }, t)).toBe(
      'Scanner secrets ran, but its results did not reach OpenCTEM: OpenCTEM answered the upload with an error (HTTP 413). Open the job log for the message.'
    )
    expect(scanProblemText({ name: 'iac', state: 'missing' }, t)).toMatch(
      /^Scanner iac did not run: .*the runner did not say why\. Open the job log/
    )
    expect(scanProblemText({ name: 'sca', state: 'failed', reason: 'no_oidc' }, t)).toContain(
      'id-token: write'
    )
  })

  it('shows an unknown state or reason word as sent, with the job log pointer', () => {
    const line = scanProblemText({ name: 'sca', state: 'exploded', reason: 'brand_new' }, t)
    expect(line).toContain('Scanner sca exploded: brand_new. the runner did not say why')
  })

  it('maps reason words to help keys', () => {
    expect(scanReasonKey(undefined)).toBe('unknown')
    expect(scanReasonKey('http_502')).toBe('http')
    expect(scanReasonKey('http_5020')).toBe('unknown')
    expect(scanReasonKey('timeout')).toBe('timeout')
    expect(scanReasonKey('error')).toBe('error')
  })

  it('translates into Vietnamese', () => {
    expect(
      scanProblemText({ name: 'sca', tool: 'trivy', state: 'failed', reason: 'timeout' }, tVi)
    ).toMatch(/^Trình quét sca \(trivy\) bị lỗi: trình quét hết thời gian/)
  })
})

describe('pipeline health lines', () => {
  it('lists each failed scanner and the outdated runner with versions', () => {
    const lines = pipelineHealthLines(
      {
        health_reasons: ['scanner_errors', 'outdated_runner'],
        sensor_version: 'v0.4.0',
        min_version: 'v0.5.0',
        latest_version: 'v0.9.0',
        scan_health: {
          scan_failures: 2,
          problems: [
            { name: 'sca', tool: 'trivy', state: 'failed', reason: 'timeout' },
            { name: 'secrets', tool: 'gitleaks', state: 'partial', reason: 'scan_failed' },
          ],
        },
      },
      t
    )
    expect(lines).toHaveLength(3)
    expect(lines[0]).toMatch(/^Scanner sca \(trivy\) failed/)
    expect(lines[1]).toMatch(/^Scanner secrets \(gitleaks\) stopped part way/)
    expect(lines[2]).toBe(
      'Runner v0.4.0 is older than the minimum v0.5.0; update the image from the Pipeline snippet (recommended: v0.9.0).'
    )
  })

  it('says the runner sent only a count when it named no scanner', () => {
    const [line] = pipelineHealthLines(
      { health_reasons: ['scanner_errors'], scan_health: { scan_failures: 3, problems: [] } },
      t
    )
    expect(line).toContain(
      'Scanner failures in the last run: 3. This runner does not say which scanner failed'
    )
  })

  it('explains an outdated runner without a known minimum', () => {
    expect(outdatedRunnerText({ sensor_version: 'v0.1.0' }, t)).toBe(
      'Runner v0.1.0 is older than the minimum supported version; update the image from the Pipeline snippet.'
    )
  })

  it('summarizes a degraded row and nothing else', () => {
    expect(healthReasonSummary('degraded', ['scanner_errors', 'outdated_runner'], t)).toBe(
      'Scanners failed in the last run, Runner older than the minimum supported version'
    )
    expect(healthReasonSummary('fresh', ['scanner_errors'], t)).toBeUndefined()
  })
})

describe('run scan lines', () => {
  it('uses the verdict scan problems, else the count pointer, else nothing', () => {
    expect(
      runScanLines(
        {
          scan_failures: 1,
          verdict_detail: { scan_problems: [{ name: 'sast', state: 'failed', reason: 'timeout' }] },
        },
        t
      )
    ).toEqual([expect.stringMatching(/^Scanner sast failed: the scanner ran out of time/)])
    expect(runScanLines({ scan_failures: 2, verdict_detail: {} }, t)[0]).toContain(
      'This runner does not say which scanner failed'
    )
    expect(runScanLines({ scan_failures: 0 }, t)).toEqual([])
  })
})

describe('HealthLines', () => {
  it('renders one item per reason, as text', () => {
    render(
      <HealthLines
        testId="lines"
        lines={['Scanner sca failed: <b>x</b>', 'Runner v0.4.0 is older than the minimum v0.5.0']}
      />
    )
    const items = screen.getByTestId('lines').querySelectorAll('li')
    expect(items).toHaveLength(2)
    // Sent labels are text, never markup.
    expect(items[0].textContent).toBe('Scanner sca failed: <b>x</b>')
    expect(items[0].querySelector('b')).toBeNull()
  })

  it('renders nothing without reasons', () => {
    const { container } = render(<HealthLines lines={[]} />)
    expect(container.firstChild).toBeNull()
  })
})

describe('scan problem i18n keys', () => {
  const keys = [
    ...Object.keys(SCAN_PROBLEM_STATE_LABEL).map((k) => `scans.ci.scanProblem.state.${k}`),
    ...Object.keys(SCAN_PROBLEM_REASON_HELP).map((k) => `scans.ci.scanProblem.reason.${k}`),
  ]
  it.each(keys)('%s is in en (equal to its fallback) and vi', (key) => {
    const fallbacks = { ...SCAN_PROBLEM_STATE_LABEL, ...SCAN_PROBLEM_REASON_HELP } as Record<
      string,
      string
    >
    expect((en as Record<string, string>)[key]).toBe(fallbacks[key.split('.').pop() as string])
    expect((vi as Record<string, string>)[key]).toBeTruthy()
  })
})
