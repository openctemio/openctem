import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import {
  WorkflowPreviewBody,
  asRunPreview,
  type WorkflowPreview,
} from '../new-scan/workflow-preview'

const base: WorkflowPreview = {
  blocking: false,
  nodes: [
    {
      step_key: 'subdomains',
      name: 'Subdomain discovery',
      capability: 'discover.subdomains@1',
      tier: 'T0',
      tool: 'subfinder',
      pinned: false,
      candidates: ['subfinder'],
      availability: { status: 'ready', sensors_online: 2, sensors_total: 2, sensors_excluded: 0 },
    },
  ],
  targets: { resolved_targets: 3, excluded_targets: 1, uncovered_targets: 0 },
}

describe('WorkflowPreviewBody', () => {
  it('says how many sensors share a chunked step, from the API', () => {
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          nodes: [{ ...base.nodes![0], chunk_size: 50, max_parallel_sensors: 2 }],
        }}
      />
    )
    expect(screen.getByTestId('preview-parallel').textContent).toContain('chunks of 50')
    expect(screen.getByTestId('preview-parallel').textContent).toContain('up to 2 sensors')
  })

  it('says nothing about chunks for a one-command step', () => {
    render(<WorkflowPreviewBody preview={base} />)
    expect(screen.queryByTestId('preview-parallel')).toBeNull()
  })

  it('shows each step with its capability, tier, tool and sensors', () => {
    render(<WorkflowPreviewBody preview={base} />)
    expect(screen.getByText('Every step can run.')).toBeInTheDocument()
    // The step is named; its capability id is on hover, not printed.
    expect(screen.queryByText('discover.subdomains@1')).toBeNull()
    expect(screen.getByText('1. Subdomain discovery')).toHaveAttribute(
      'title',
      'discover.subdomains@1'
    )
    expect(screen.getByText('T0')).toBeInTheDocument()
    expect(screen.getByText('picks subfinder')).toBeInTheDocument()
    expect(screen.getByText('ready, 2/2 online')).toBeInTheDocument()
    expect(screen.getByText(/3 targets resolved, 1 excluded by scope/)).toBeInTheDocument()
  })

  it('gives no green all-clear while a target can never be scanned', () => {
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          targets: {
            ...base.targets,
            error: { code: 'SCAN_WINDOW_NEVER_OPENS', message: 'never' },
            windows: {
              governed: true,
              total: 1,
              waiting_count: 0,
              never_count: 1,
              never: [{ target: 'app.example.com', blocking: [] }],
            },
          },
        }}
      />
    )
    expect(
      screen.getByText(/1 target can never be scanned under its scan windows/)
    ).toBeInTheDocument()
    expect(screen.queryByText('Every step can run.')).toBeNull()
    expect(screen.queryByTestId('preview-all-clear')).toBeNull()
  })

  it('shows what the trigger would refuse with, and the targets that wait for a scan window', () => {
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          blocking: true,
          targets: {
            ...base.targets,
            windows: {
              governed: true,
              total: 3,
              waiting_count: 1,
              waiting: [
                {
                  target: 'app.example.com',
                  next_open_at: '2026-10-08T00:00:00Z',
                  blocking: [
                    { source_id: 'p1', name: 'Change freeze', kind: 'blackout', origin: 'policy' },
                  ],
                },
              ],
              never_count: 0,
              never: [],
              next_open_at: '2026-10-08T00:00:00Z',
            },
          },
          nodes: [
            {
              ...base.nodes![0],
              tool: 'checkov',
              pinned: true,
              availability: { status: 'no_sensor', sensors_online: 0, sensors_total: 0 },
              blocking: {
                code: 'INVALID',
                message: 'Step "iac": its params are not valid.',
              },
            },
          ],
        }}
      />
    )
    expect(screen.getByText('The scan would not start as it is')).toBeInTheDocument()
    expect(screen.getByText('Step "iac": its params are not valid.')).toBeInTheDocument()
    expect(screen.getByText('runs checkov')).toBeInTheDocument()
    expect(screen.getByText('no sensor')).toBeInTheDocument()
    expect(screen.getByTestId('window-waits-waiting').textContent).toContain('app.example.com')
    expect(screen.getByTestId('window-waits-waiting').textContent).toContain('Change freeze')
  })

  it('lists the targets exclusions leave out, with the matching rules', () => {
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          targets: {
            ...base.targets,
            excluded_targets: 5,
            excluded_detail: [
              {
                target: 'old.acme.io',
                rules: [{ kind: 'exclusion', id: 'x1', pattern: 'old.acme.io' }],
              },
              {
                target: 'https://app.acme.io/x/%zz',
                rules: [
                  {
                    kind: 'exclusion',
                    id: 'x2',
                    pattern: 'https://app.acme.io/admin',
                    path_unreadable: true,
                  },
                ],
              },
              {
                target: '198.51.100.20',
                rules: [
                  {
                    kind: 'exclusion',
                    id: 'x3',
                    pattern: 'vpn.acme.io',
                    resolved_name: 'vpn.acme.io',
                  },
                ],
              },
              {
                target: 'new.acme.io',
                rules: [
                  {
                    kind: 'exclusion',
                    id: 'x4',
                    pattern: '*.was.acme.io',
                    other_name: 'former',
                    known_as: 'a.was.acme.io',
                  },
                ],
              },
              // For a reader who may not see the exclusion.
              { target: 'newer.acme.io', rules: [{ kind: 'exclusion', other_name: 'merged' }] },
              { target: '198.51.100.0/29', cut: true, removed_addresses: 1 },
              {
                target: 'shop.acme.io',
                web_only: true,
                rules: [
                  {
                    kind: 'exclusion',
                    id: 'x5',
                    pattern: 'https://shop.acme.io:8443',
                    other_site: true,
                  },
                ],
              },
            ],
          },
        }}
      />
    )
    const list = screen.getByTestId('excluded-targets')
    expect(list).toHaveTextContent('6 targets left out by exclusions')
    expect(list).toHaveTextContent('Not scanned: the path of this URL cannot be read')
    expect(list).toHaveTextContent('Not scanned: an excluded name resolves to this address')
    expect(list).toHaveTextContent(
      'Not scanned: it was named a.was.acme.io before, and *.was.acme.io is excluded'
    )
    expect(list).toHaveTextContent('Not scanned: another name of this asset is excluded')
    expect(list).toHaveTextContent('Range scanned without 1 excluded address(es)')
    expect(list).toHaveTextContent('Matching rule not recorded')
    expect(list).not.toHaveTextContent('shop.acme.io')
    const web = screen.getByTestId('web-excluded-targets')
    expect(web).toHaveTextContent('1 target left out by web tools only')
    expect(web).toHaveTextContent('Not scanned: part of its host is excluded')
    expect(web).toHaveTextContent('Exclusion https://shop.acme.io:8443')
    expect(screen.getByRole('link', { name: 'Exclusion old.acme.io' })).toHaveAttribute(
      'href',
      '/scope?view=out'
    )
  })

  it('shows no exclusion list when nothing was left out', () => {
    render(<WorkflowPreviewBody preview={base} />)
    expect(screen.queryByTestId('excluded-targets')).toBeNull()
  })

  it('says why a step with no tool is skipped, and its dependents too', () => {
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          nodes: [
            {
              step_key: 'shots',
              name: 'Screenshots',
              capability: 'capture.screenshot',
              pinned: false,
              candidates: [],
              skipped: { code: 'TOOL_NOT_INSTALLED', message: 'server text' },
            },
            {
              step_key: 'report',
              name: 'Report',
              pinned: false,
              candidates: [],
              skipped: { code: 'DEPENDENCY_SKIPPED', message: 'server text' },
            },
          ],
        }}
      />
    )
    const lines = screen.getAllByTestId('preview-skipped').map((e) => e.textContent)
    expect(lines[0]).toBe('Skipped: no installed tool provides capture.screenshot yet.')
    expect(lines[1]).toBe('Skipped: it needs the results of a step that is skipped.')
  })

  // A scan runs what is supported: a run skips a required step that no tool
  // or sensor here runs (server step_support.go) although the preview calls
  // it blocking, so it reads as a skip and the scan is not "refused".
  it('reads a step with no tool or sensor as skipped, required or not', () => {
    const node = { ...base.nodes![0], tool: 'checkov', pinned: true }
    render(
      <WorkflowPreviewBody
        preview={{
          ...base,
          blocking: true,
          nodes: [
            {
              ...node,
              blocking: {
                code: 'NO_SENSOR_FOR_TOOL',
                message: 'Step "iac": No sensor has checkov.',
              },
            },
            { ...node, step_key: 'second', name: 'Second', blocking: undefined },
          ],
        }}
      />
    )
    expect(screen.queryByText('The scan would not start as it is')).toBeNull()
    expect(screen.getByTestId('preview-skipped').textContent).toBe(
      'Skipped: no sensor can run its tool.'
    )
    expect(screen.getByTestId('preview-runs-in-part').textContent).toContain('1 step is skipped')
  })

  it('says when no step can run: the scan is saved, its start waits', () => {
    const preview = asRunPreview({
      ...base,
      blocking: true,
      nodes: [
        {
          ...base.nodes![0],
          blocking: { code: 'TOOL_NOT_FOUND', message: 'tool gone' },
        },
      ],
    })
    expect(preview).toMatchObject({ blocking: false, toolSkips: 1, noStepRuns: true })
    expect(preview.nodes?.[0].skipped?.code).toBe('TOOL_NOT_INSTALLED')
    render(<WorkflowPreviewBody preview={preview} />)
    expect(screen.getByTestId('preview-no-step-runs')).toBeInTheDocument()
  })
})
