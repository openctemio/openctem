import { beforeEach, describe, expect, it, vi } from 'vitest'
import { StrictMode } from 'react'
import { render, screen, waitFor } from '@testing-library/react'

const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
const panel = vi.hoisted(() => ({ props: [] as { initialCode?: string; purpose?: string }[] }))

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))
vi.mock('@/lib/permissions', () => ({
  Permission: { SensorsPair: 'sensors:pair' },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({ useSensor: () => ({ data: undefined }) }))
vi.mock('../sensor-pairing-steps', () => ({
  EnterCodePanel: (p: { initialCode?: string; purpose?: string }) => {
    panel.props.push(p)
    return <div data-testid="enter-code">{p.initialCode ?? 'no code'}</div>
  },
}))

import { ActivateSensor, takeCodeFromLocation } from '../activate-sensor'

describe('takeCodeFromLocation', () => {
  it('normalises the code and drops it from the address', () => {
    expect(takeCodeFromLocation('?code=k7qm-4ztd')).toEqual({ code: 'K7QM-4ZTD', rest: '' })
    expect(takeCodeFromLocation('?x=1&code=K7QM4ZTD')).toEqual({ code: 'K7QM-4ZTD', rest: '?x=1' })
  })
  it('ignores what cannot be a code', () => {
    expect(takeCodeFromLocation('?code=<script>')).toEqual({ code: '', rest: '' })
    expect(takeCodeFromLocation('')).toEqual({ code: '', rest: '' })
  })
})

describe('ActivateSensor', () => {
  beforeEach(() => {
    panel.props = []
    perms.granted = new Set(['sensors:pair'])
    window.history.replaceState(null, '', '/activate?code=k7qm-4ztd')
  })

  it('reads the code from the link, removes it from the address bar and hands it to the review', async () => {
    render(<ActivateSensor />)
    expect(await screen.findByTestId('enter-code')).toHaveTextContent('K7QM-4ZTD')
    await waitFor(() => expect(window.location.search).toBe(''))
    expect(window.location.pathname).toBe('/activate')
  })

  it('keeps the code when effects run twice (strict mode)', async () => {
    render(
      <StrictMode>
        <ActivateSensor />
      </StrictMode>
    )
    expect(await screen.findByTestId('enter-code')).toHaveTextContent('K7QM-4ZTD')
    await waitFor(() => expect(window.location.search).toBe(''))
    expect(screen.getByTestId('enter-code')).toHaveTextContent('K7QM-4ZTD')
  })

  it('asks for the code when the link carried none', async () => {
    window.history.replaceState(null, '', '/activate')
    render(<ActivateSensor />)
    expect(await screen.findByTestId('enter-code')).toHaveTextContent('no code')
  })

  it('says who may pair instead of showing the form', () => {
    perms.granted = new Set()
    render(<ActivateSensor />)
    expect(screen.queryByTestId('enter-code')).toBeNull()
    expect(screen.getByText(/permission to pair sensors/i)).toBeInTheDocument()
  })
})

// A setup page may open /activate for a purpose. The link only changes what
// the review proposes; it never approves and never names the profile.
describe('ActivateSensor opened for a purpose', () => {
  beforeEach(() => {
    panel.props = []
    perms.granted = new Set(['sensors:pair'])
  })

  it('passes the known purpose to the review and cleans the address', async () => {
    window.history.replaceState(null, '', '/activate?code=k7qm-4ztd&for=external-scanning')
    render(<ActivateSensor />)
    expect(await screen.findByTestId('enter-code')).toHaveTextContent('K7QM-4ZTD')
    expect(panel.props.at(-1)?.purpose).toBe('external-scanning')
    await waitFor(() => expect(window.location.search).toBe(''))
  })

  it('drops a purpose it does not know, and a profile named by the link', async () => {
    window.history.replaceState(null, '', '/activate?for=collector:edge_sync&grant_profile=x')
    render(<ActivateSensor />)
    await screen.findByTestId('enter-code')
    expect(panel.props.at(-1)?.purpose).toBeUndefined()
  })
})
