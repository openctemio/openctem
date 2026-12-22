/**
 * /exposure-chains: a failed read says so (it used to render "No relationship
 * data yet"), and a step outside the viewer's scope renders as a placeholder.
 * The /attack-paths view has its own tests (attack-path-view.test.tsx).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), refresh: vi.fn() }),
  usePathname: () => '/exposure-chains',
  useSearchParams: () => new URLSearchParams(),
}))

const chains = vi.fn()
vi.mock('@/features/attack-surface', async (orig) => ({
  ...(await orig<typeof import('@/features/attack-surface')>()),
  useExposureChains: () => chains(),
}))

import ExposureChainsPage from '../exposure-chains/page'

const apiError = new Error('boom: upstream timeout')

beforeEach(() => {
  chains.mockReset()
})

describe('/exposure-chains', () => {
  it('shows an error state, not the empty state, when the read fails', () => {
    chains.mockReturnValue({
      chains: undefined,
      error: apiError,
      isLoading: false,
      mutate: vi.fn(),
    })
    render(<ExposureChainsPage />)
    expect(screen.getByText(/Couldn't load exposure chains/i)).toBeInTheDocument()
    expect(screen.queryByText(/No relationship data yet/i)).not.toBeInTheDocument()
  })

  it('renders a step outside the viewer scope as a placeholder without a name', () => {
    const hop = (id: string, name: string) => ({
      hidden: false,
      assetId: id,
      name,
      assetType: 'host',
      exposure: 'private',
    })
    chains.mockReturnValue({
      chains: {
        summary: { entryPoints: 1, targetsAtRisk: 1, totalChains: 1, hasRelationshipData: true },
        chains: [
          {
            entryPointId: '',
            entryPointName: '',
            targetId: 't1',
            targetName: 'my-crown-jewel',
            targetCriticality: 'critical',
            isCrownJewel: true,
            hops: [
              { hidden: true, assetId: '', name: '', assetType: '', exposure: '' },
              { hidden: true, assetId: '', name: '', assetType: '', exposure: '' },
              hop('t1', 'my-crown-jewel'),
            ],
            length: 2,
            kevCount: 1,
            criticalCount: 0,
            score: 10,
          },
        ],
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    render(<ExposureChainsPage />)
    expect(screen.getAllByText('Outside your access')).toHaveLength(2)
    expect(screen.getByText('my-crown-jewel')).toBeInTheDocument()
    // Only the visible asset opens its step detail (the graph-page rule: a sheet, not a link).
    expect(screen.getAllByRole('button', { name: /my-crown-jewel/i })).toHaveLength(1)
    expect(screen.getAllByTestId('chain-node')).toHaveLength(1)
    // The node opens its step sheet; "View findings" is inside it, values translated.
    fireEvent.click(screen.getByTestId('chain-node'))
    const sheet = screen.getByTestId('exposure-chain-step-sheet')
    expect(within(sheet).getByRole('link', { name: 'View findings' })).toHaveAttribute(
      'href',
      '/findings?asset_id=t1'
    )
    expect(sheet).toHaveTextContent('Private')
    expect(sheet).not.toHaveTextContent(/\bprivate\b/)
    // Each chain opens the attack-path view of its target.
    expect(screen.getByTestId('chain-attack-paths-link')).toHaveAttribute(
      'href',
      '/attack-paths?target=t1'
    )
  })

  const directTarget = {
    entryPointId: 'w1',
    entryPointName: 'legacy.example.com',
    targetId: 'w1',
    targetName: 'legacy.example.com',
    targetCriticality: 'high',
    isCrownJewel: false,
    hops: [
      {
        hidden: false,
        assetId: 'w1',
        name: 'legacy.example.com',
        assetType: 'website',
        exposure: 'public',
      },
    ],
    length: 0,
    kevCount: 1,
    criticalCount: 1,
    score: 39,
  }
  const read = (summary: object, list: object[]) =>
    chains.mockReturnValue({
      chains: {
        summary: { entryPoints: 0, targetsAtRisk: 0, totalChains: 0, ...summary },
        chains: list,
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })

  it('lists a target directly on the internet when there are no relationships', () => {
    read({ entryPoints: 1, targetsAtRisk: 1, totalChains: 1, hasRelationshipData: false }, [
      directTarget,
    ])
    render(<ExposureChainsPage />)
    expect(screen.getByText('legacy.example.com')).toBeInTheDocument()
    expect(screen.queryByText('No relationship data yet')).not.toBeInTheDocument()
    expect(screen.getByTestId('direct-targets-only')).toHaveTextContent(
      /Only targets directly on the internet can be shown/
    )
  })

  it('says how to get relationships when there is nothing to show without them', () => {
    read({ hasRelationshipData: false }, [])
    render(<ExposureChainsPage />)
    expect(screen.getByText('No relationship data yet')).toBeInTheDocument()
    expect(screen.getByText(/A discovery scan or an import adds them/)).toBeInTheDocument()
  })

  it('limits "no chain" to what the reader may see and the relationships known', () => {
    read({ hasRelationshipData: true }, [])
    render(<ExposureChainsPage />)
    expect(screen.getByText(/No known path to .* among assets you can see/)).toBeInTheDocument()
  })

  it('shows entry points and targets once, without a second figure for the chains', () => {
    read({ entryPoints: 1, targetsAtRisk: 1, totalChains: 1, hasRelationshipData: true }, [
      directTarget,
    ])
    render(<ExposureChainsPage />)
    expect(screen.getByText('Entry points')).toBeInTheDocument()
    expect(screen.getByText('Targets at risk')).toBeInTheDocument()
    expect(screen.queryByText('Entry-point to dangerous asset')).not.toBeInTheDocument()
    expect(screen.queryByTestId('direct-targets-only')).not.toBeInTheDocument()
  })

  it('marks a step the organization excluded from scanning and offers no findings of it', () => {
    const hop = (id: string, name: string, notScanned = false) => ({
      hidden: false,
      assetId: id,
      name,
      assetType: 'host',
      exposure: 'private',
      notScanned,
    })
    chains.mockReturnValue({
      chains: {
        summary: { entryPoints: 1, targetsAtRisk: 1, totalChains: 1, hasRelationshipData: true },
        chains: [
          {
            entryPointId: 'e1',
            entryPointName: 'vpn',
            targetId: 't1',
            targetName: 'billing-db',
            targetCriticality: 'critical',
            isCrownJewel: true,
            hops: [hop('e1', 'vpn'), hop('m1', 'fragile-plc', true), hop('t1', 'billing-db')],
            length: 2,
            kevCount: 1,
            criticalCount: 0,
            score: 10,
          },
        ],
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    render(<ExposureChainsPage />)
    expect(screen.getAllByTestId('node-not-scanned')).toHaveLength(1)
    fireEvent.click(screen.getByRole('button', { name: /fragile-plc/ }))
    const sheet = screen.getByTestId('exposure-chain-step-sheet')
    expect(sheet).toHaveTextContent('Not scanned by your rule')
    expect(within(sheet).queryByRole('link', { name: 'View findings' })).toBeNull()
  })

  it('counts a way in that is not scanned apart, beside the chain that starts there', () => {
    chains.mockReturnValue({
      chains: {
        summary: {
          entryPoints: 0,
          entryPointsNotScanned: 1,
          targetsAtRisk: 1,
          totalChains: 1,
          hasRelationshipData: true,
        },
        chains: [
          {
            entryPointId: 'g1',
            entryPointName: 'old-gateway',
            targetId: 't1',
            targetName: 'billing-db',
            targetCriticality: 'critical',
            isCrownJewel: true,
            hops: [
              {
                hidden: false,
                assetId: 'g1',
                name: 'old-gateway',
                assetType: 'host',
                exposure: 'public',
                notScanned: true,
              },
              {
                hidden: false,
                assetId: 't1',
                name: 'billing-db',
                assetType: 'host',
                exposure: 'private',
                notScanned: false,
              },
            ],
            length: 1,
            kevCount: 1,
            criticalCount: 0,
            score: 10,
          },
        ],
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    render(<ExposureChainsPage />)
    expect(screen.getByText('1 way in is not scanned by your rule')).toBeInTheDocument()
    expect(screen.getByTestId('node-not-scanned')).toBeInTheDocument()
  })
})
