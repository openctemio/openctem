import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import { ApiClientError } from '@/lib/api/error-handler'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver
// Radix Select calls these; jsdom does not implement them.
Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false
Element.prototype.releasePointerCapture ??= () => {}

const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
const api = vi.hoisted(() => ({
  lookup: vi.fn(),
  expect: vi.fn(),
  approve: vi.fn(),
  reject: vi.fn(),
  expectation: { data: undefined as unknown, error: undefined as unknown },
  expectationIds: [] as (string | null)[],
}))

const tenant = vi.hoisted(() => ({
  current: { id: 'org-1', slug: 'acme', name: 'Acme', role: 'owner' } as {
    id: string
    slug: string
    name?: string
    role: string
  } | null,
}))
vi.mock('@/context/tenant-provider', () => ({
  useTenant: () => ({ currentTenant: tenant.current }),
}))

vi.mock('@/lib/permissions', () => ({
  Permission: {
    SensorsPair: 'sensors:pair',
    SensorsApprove: 'sensors:approve',
    SensorsRead: 'sensors:read',
    ScanZonesRead: 'zones:read',
    ScanZonesWrite: 'sensors:zones:write',
    SensorsGrantWiden: 'sensors:grant:widen',
    ScopeWrite: 'attack_surface:scope:write',
  },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
vi.mock('@/lib/api/scan-zone-hooks', () => ({
  useScanZones: () => ({ data: { data: [{ id: 'z1', name: 'dmz' }] } }),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  invalidateSensorsCache: vi.fn(async () => undefined),
  useTenantSensorStats: (cfg?: { isPaused?: () => boolean }) => ({
    data: cfg?.isPaused?.()
      ? undefined
      : { products: [{ id: 'openctemio-sensor', image: 'ghcr.io/example/sensor:1.2.3' }] },
  }),
}))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({
  lookupPairing: api.lookup,
  createPairingExpectation: api.expect,
  approvePairing: api.approve,
  rejectPairing: api.reject,
  pairingSettled: (s?: string) => ['approved', 'completed', 'denied', 'expired'].includes(s ?? ''),
  usePairingExpectation: (id: string | null) => {
    api.expectationIds.push(id)
    return id ? api.expectation : { data: undefined, error: undefined }
  },
}))

const scope = vi.hoisted(() => ({ bulk: vi.fn(), report: vi.fn() }))
vi.mock('@/features/scope/api/use-scope-api', () => ({
  createScopeTargetsBulk: scope.bulk,
  invalidateScopeCache: vi.fn(async () => undefined),
}))
vi.mock('@/features/scope/components/add-to-scope-action', () => ({
  reportBulkResult: scope.report,
}))

import { EnterCodePanel, PairingReview } from '../sensor-pairing-steps'

const onApproved = vi.fn()
const onClose = vi.fn()
const panel = () => <EnterCodePanel onApproved={onApproved} onClose={onClose} />

const future = () => new Date(Date.now() + 9 * 60_000).toISOString()

function pendingView(over: Record<string, unknown> = {}) {
  return {
    id: 'p1',
    mode: 'forward',
    status: 'pending',
    sas: '512 · tiger · violet · anchor',
    key_fingerprint: 'SHA256:abc',
    host_facts: { hostname: 'dmz-01', os: 'linux', arch: 'amd64', sensor_version: '0.9.0' },
    source_ip: '203.0.113.7',
    source_network: 'public',
    approver_ip: '198.51.100.20',
    organization_id: 'org-1',
    organization_name: 'Acme',
    created_at: new Date(Date.now() - 3 * 60_000).toISOString(),
    expires_at: future(),
    step_up: 'totp',
    fingerprint_choices: [
      '108 · apple · river · stone',
      '512 · tiger · violet · anchor',
      '733 · cloud · ember · north',
    ],
    ...over,
  }
}

/** Pick the fingerprint the host shows (or another one). */
async function pick(user: ReturnType<typeof userEvent.setup>, sas = '512, tiger, violet, anchor') {
  await user.click(await screen.findByRole('radio', { name: sas }))
}

/** A product that needs its role at approval (a scanning sensor is asked its name only). */
const otherProduct = { host_facts: { hostname: 'dmz-01', product: 'openctem-asset-collector' } }

async function openMoreOptions(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: /more options/i }))
}

async function findByCode(user: ReturnType<typeof userEvent.setup>) {
  // A complete code looks the sensor up on its own.
  await user.type(screen.getByLabelText('Pairing code'), 'k7qm-4ztd')
}

describe('EnterCodePanel', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms.granted = new Set(['sensors:pair', 'sensors:approve', 'zones:read'])
    api.expectation = { data: undefined, error: undefined }
    api.expectationIds = []
    tenant.current = { id: 'org-1', slug: 'acme', name: 'Acme', role: 'owner' }
  })

  it('looks up the normalised code and offers three fingerprints, host facts and source address', async () => {
    api.lookup.mockResolvedValue(pendingView())
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    expect(api.lookup).toHaveBeenCalledWith('K7QM4ZTD')
    // The real fingerprint is never shown on its own: the approver picks
    // the one the host shows out of three.
    expect(await screen.findAllByRole('radio', { name: /tiger|apple|cloud/ })).toHaveLength(3)
    expect(screen.queryByTestId('pairing-fingerprint')).not.toBeInTheDocument()
    // What helps to recognise the machine is in sight, the rest one click away.
    expect(screen.getByText('dmz-01')).toBeInTheDocument()
    expect(screen.getByText('203.0.113.7 (public internet)')).toBeInTheDocument()
    expect(screen.queryByText('SHA256:abc')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Details' }))
    expect(screen.getByTestId('pairing-scope-note')).toHaveTextContent(/organization's scope/i)
    expect(screen.getByText('198.51.100.20')).toBeInTheDocument()
    expect(screen.getByText('3 min ago')).toBeInTheDocument()
    expect(screen.getByText('SHA256:abc')).toBeInTheDocument()
  })

  it('answers every miss with the same message (uniform 404)', async () => {
    api.lookup.mockRejectedValue(new ApiClientError('Pairing request not found', 'NOT_FOUND', 404))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Code not found or expired')
    // And where the current code is.
    expect(alert).toHaveTextContent('docker logs openctem-sensor')
  })

  it('says the same for input that cannot be a code, without calling the API', async () => {
    const user = userEvent.setup()
    render(panel())
    await user.type(screen.getByLabelText('Pairing code'), 'nope')
    await user.click(screen.getByRole('button', { name: /find sensor/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Code not found or expired')
    expect(api.lookup).not.toHaveBeenCalled()
  })

  it('reports rate limiting', async () => {
    api.lookup.mockRejectedValue(new ApiClientError('slow down', 'RATE_LIMIT_EXCEEDED', 429))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    expect(await screen.findByRole('alert')).toHaveTextContent(/too many attempts/i)
  })

  it('keeps Approve disabled until a fingerprint is picked and the step-up code is given', async () => {
    api.lookup.mockResolvedValue(pendingView())
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    const approve = await screen.findByRole('button', { name: /^approve into acme$/i })
    expect(approve).toBeDisabled()
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    expect(approve).toBeDisabled()
    await pick(user)
    expect(screen.getByRole('radio', { name: '512, tiger, violet, anchor' })).toHaveAttribute(
      'aria-checked',
      'true'
    )
    expect(approve).toBeEnabled()
  })

  it('says a wrong pick closed the request, and leads back to the code field', async () => {
    api.lookup.mockResolvedValue(pendingView())
    api.approve.mockRejectedValue(new ApiClientError('closed', 'FINGERPRINT_MISMATCH', 409))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await pick(user, '108, apple, river, stone')
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    expect(api.approve.mock.calls[0][1].fingerprint).toBe('108 · apple · river · stone')
    expect(await screen.findByRole('alert')).toHaveTextContent(/request was closed/i)
    expect(screen.queryByRole('button', { name: /^approve into acme$/i })).toBeNull()
    expect(screen.queryByRole('radio')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Enter the new code' }))
    expect(screen.getByRole('textbox', { name: /pairing code/i })).toHaveValue('')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('looks up the code from the link once and never approves on its own', async () => {
    api.lookup.mockResolvedValue(pendingView())
    const { rerender } = render(
      <EnterCodePanel initialCode="K7QM-4ZTD" onApproved={onApproved} onClose={onClose} />
    )
    expect(await screen.findAllByRole('radio', { name: /tiger|apple|cloud/ })).toHaveLength(3)
    rerender(<EnterCodePanel initialCode="K7QM-4ZTD" onApproved={onApproved} onClose={onClose} />)
    expect(api.lookup).toHaveBeenCalledTimes(1)
    expect(api.lookup).toHaveBeenCalledWith('K7QM4ZTD')
    expect(api.approve).not.toHaveBeenCalled()
  })

  it('sends the picked fingerprint, the step-up proof, the code and the default narrow profile', async () => {
    api.lookup.mockResolvedValue(pendingView(otherProduct))
    api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await openMoreOptions(user)
    await user.click(await screen.findByRole('button', { name: 'dmz' }))
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    expect(api.approve).toHaveBeenCalledWith('p1', {
      code: 'K7QM4ZTD',
      fingerprint: '512 · tiger · violet · anchor',
      organization_id: 'org-1',
      step_up: { totp: '123456' },
      name: 'dmz-01',
      type: 'worker',
      zone_ids: ['z1'],
      grant_profile: 'internal-network-scanner',
      position: 'inside',
    })
    await waitFor(() =>
      expect(onApproved).toHaveBeenCalledWith(expect.objectContaining({ sensor_id: 's1' }))
    )
  })

  it('asks where the sensor stands, Inside the network chosen, and sends the answer', async () => {
    api.lookup.mockResolvedValue(pendingView())
    api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await screen.findByRole('radiogroup', { name: 'Where does this sensor stand?' })
    const inside = screen.getByRole('radio', { name: 'Inside the network' })
    const outside = screen.getByRole('radio', { name: 'On the internet' })
    expect(inside).toBeChecked()
    expect(outside).toHaveAccessibleDescription('Results count as the view from outside.')
    await user.click(outside)
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    expect(api.approve.mock.calls[0][1]).toMatchObject({ position: 'outside' })
  })

  it('asks for the password when the account has no TOTP, and clears it after a failure', async () => {
    api.lookup.mockResolvedValue(pendingView({ step_up: 'password' }))
    api.approve.mockRejectedValue(new ApiClientError('no', 'STEP_UP_FAILED', 403))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await pick(user)
    await user.type(screen.getByLabelText('Your password'), 'hunter2')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    expect(api.approve.mock.calls[0][1].step_up).toEqual({ password: 'hunter2' })
    expect(await screen.findByRole('alert')).toHaveTextContent(/re-authentication failed/i)
    expect(screen.getByLabelText('Your password')).toHaveValue('')
  })

  it('never offers the broad legacy grant', async () => {
    api.lookup.mockResolvedValue(pendingView(otherProduct))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await openMoreOptions(user)
    await user.click(await screen.findByTestId('grant-profile'))
    expect(screen.queryByRole('option', { name: /legacy/i })).not.toBeInTheDocument()
    expect(screen.getAllByRole('option').length).toBe(7)
  })

  it('cannot approve without sensors:approve', async () => {
    perms.granted = new Set(['sensors:pair'])
    api.lookup.mockResolvedValue(pendingView())
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    expect(screen.getByRole('button', { name: /^approve into acme$/i })).toBeDisabled()
    expect(screen.getByText(/permission to approve sensors/i)).toBeInTheDocument()
  })

  it('shows no approval form before the sensor revealed its nonce', async () => {
    api.lookup.mockResolvedValue(pendingView({ sas: '' }))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    expect(await screen.findByText(/has not finished its handshake/i)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^approve into acme$/i })).not.toBeInTheDocument()
  })

  it('names the organization the sensor joins and warns against codes sent by others', async () => {
    api.lookup.mockResolvedValue(pendingView())
    const user = userEvent.setup()
    render(panel())
    expect(screen.getByTestId('pairing-phishing-warning')).toHaveTextContent(
      /never approve a link or code someone sent you/i
    )
    await findByCode(user)
    expect(await screen.findByTestId('pairing-organization')).toHaveTextContent(
      'The sensor joins Acme'
    )
    // Without a click, and after the question.
    const warning = screen.getByTestId('pairing-phishing-warning')
    expect(warning).toHaveTextContent(/never approve a link or code someone sent you/i)
    const question = screen.getByTestId('pairing-fingerprint-picker')
    expect(question.compareDocumentPosition(warning)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
  })

  it('refuses to approve once the page shows another organization than the review', async () => {
    api.lookup.mockResolvedValue(
      pendingView({ organization_id: 'org-2', organization_name: 'Other' })
    )
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    expect(await screen.findByTestId('pairing-org-mismatch')).toHaveTextContent(
      /organization changed/i
    )
    expect(screen.queryByRole('button', { name: /^approve/i })).not.toBeInTheDocument()
  })

  it('explains an approval the API refused after a switch of organization', async () => {
    api.lookup.mockResolvedValue(pendingView())
    api.approve.mockRejectedValue(new ApiClientError('changed', 'ORGANIZATION_MISMATCH', 409))
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/organization changed since/i)
  })

  it('marks a request from a private address and its provider', async () => {
    api.lookup.mockResolvedValue(
      pendingView({ source_ip: '10.1.2.3', source_network: 'private', source_provider: '' })
    )
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    expect(await screen.findByText('10.1.2.3 (private network)')).toBeInTheDocument()
  })

  it('rejects a request', async () => {
    api.lookup.mockResolvedValue(pendingView())
    api.reject.mockResolvedValue(undefined)
    const user = userEvent.setup()
    render(panel())
    await findByCode(user)
    await user.click(await screen.findByRole('button', { name: /^reject$/i }))
    expect(api.reject).toHaveBeenCalledWith('p1', 'K7QM4ZTD')
    await waitFor(() => expect(onClose).toHaveBeenCalled())
  })
  describe('re-pair', () => {
    const repairView = () =>
      pendingView({
        repair_sensor_id: 's-old',
        repair_sensor_name: 'edge-01',
        repair_reason: 'host_moved',
        repair_before: {
          hostname: 'old-host',
          ip_address: '192.0.2.10',
          os: 'linux',
          arch: 'amd64',
          version: '0.30.0',
          last_seen_at: new Date(Date.now() - 2 * 86_400_000).toISOString(),
        },
      })

    it('compares what the platform knew with the host asking, and marks changes', async () => {
      api.lookup.mockResolvedValue(repairView())
      const user = userEvent.setup()
      render(panel())
      await findByCode(user)
      const table = await screen.findByTestId('repair-comparison')
      expect(table).toHaveTextContent('old-host')
      expect(table).toHaveTextContent('192.0.2.10')
      expect(table).toHaveTextContent('Reason given: The host was rebuilt or moved')
      // hostname, address and version differ; the system does not.
      expect(screen.getAllByText('changed')).toHaveLength(3)
    })

    it('keeps the registration: no name, type, zones or profile, and names the re-paired sensor', async () => {
      api.lookup.mockResolvedValue(repairView())
      api.approve.mockResolvedValue({ ...repairView(), status: 'approved', sensor_id: 's-old' })
      const user = userEvent.setup()
      render(panel())
      await findByCode(user)
      await screen.findByTestId('repair-comparison')
      expect(screen.queryByTestId('grant-profile')).not.toBeInTheDocument()
      expect(screen.queryByTestId('sensor-position')).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'dmz' })).not.toBeInTheDocument()
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      await user.click(screen.getByRole('button', { name: 'Approve re-pair of edge-01' }))
      await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
      expect(api.approve.mock.calls[0][1]).toMatchObject({ repair_sensor_id: 's-old' })
      expect(api.approve.mock.calls[0][1].position).toBeUndefined()
    })

    it('explains a re-pair the API refused because the approval named no sensor', async () => {
      api.lookup.mockResolvedValue(repairView())
      api.approve.mockRejectedValue(new ApiClientError('no', 'REPAIR_NOT_ACKNOWLEDGED', 409))
      const user = userEvent.setup()
      render(panel())
      await findByCode(user)
      await screen.findByTestId('repair-comparison')
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      await user.click(screen.getByRole('button', { name: 'Approve re-pair of edge-01' }))
      expect(
        await screen.findByText(/This request replaces the key of an existing sensor/)
      ).toHaveAttribute('role', 'alert')
    })
  })

  describe('trust and networks at approval', () => {
    const setupPerms = [
      'sensors:pair',
      'sensors:approve',
      'zones:read',
      'sensors:zones:write',
      'sensors:grant:widen',
      'attack_surface:scope:write',
    ]
    const review = (over: Record<string, unknown> = {}, ranges?: string[]) => (
      <PairingReview
        view={pendingView({ mode: 'reverse', trust_eligible: true, ...over }) as never}
        onApproved={onApproved}
        onDone={onClose}
        defaultRanges={ranges}
      />
    )

    it('sends trusted and the stated networks, then adds them to scope as its own request', async () => {
      perms.granted = new Set(setupPerms)
      api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
      scope.bulk.mockResolvedValue({ created: 1 })
      const user = userEvent.setup()
      render(review({}, ['10.0.0.0/16']))
      // Ticked by default: the approver compared the fingerprint.
      const trusted = await screen.findByRole('checkbox', {
        name: /trusted: it may run active checks now/i,
      })
      expect(trusted).toBeChecked()
      expect(screen.getByLabelText(/networks it scans/i)).toHaveValue('10.0.0.0/16')
      await user.type(screen.getByLabelText(/networks it scans/i), ', 192.168.5.7')
      expect(
        screen.getByRole('checkbox', { name: /also add these networks to scope/i })
      ).toBeChecked()
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
      await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
      expect(api.approve).toHaveBeenCalledWith(
        'p1',
        expect.objectContaining({
          trusted: true,
          ranges: ['10.0.0.0/16', '192.168.5.7'],
          grant_profile: 'internal-network-scanner',
        })
      )
      // Scope goes through the scope service after the approval.
      await waitFor(() => expect(scope.bulk).toHaveBeenCalledTimes(1))
      expect(scope.bulk.mock.invocationCallOrder[0]).toBeGreaterThan(
        api.approve.mock.invocationCallOrder[0]
      )
      expect(scope.bulk).toHaveBeenCalledWith(
        expect.objectContaining({
          items: [
            { target_type: 'cidr', pattern: '10.0.0.0/16' },
            { target_type: 'ip_address', pattern: '192.168.5.7' },
          ],
        })
      )
      expect(scope.report).toHaveBeenCalled()
    })

    it('starts with Trusted ticked; unticking keeps the sensor New', async () => {
      perms.granted = new Set(setupPerms)
      api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
      const user = userEvent.setup()
      render(review({}, ['10.0.0.0/16']))
      const trusted = await screen.findByRole('checkbox', {
        name: /trusted: it may run active checks now/i,
      })
      expect(trusted).toBeChecked()
      await user.click(trusted)
      expect(trusted).not.toBeChecked()
      await user.click(screen.getByRole('checkbox', { name: /also add these networks to scope/i }))
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
      await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
      expect(api.approve.mock.calls[0][1].trusted).toBeUndefined()
      expect(scope.bulk).not.toHaveBeenCalled()
    })

    it('ticks Trusted for a collector too, worded for its reports', async () => {
      perms.granted = new Set(setupPerms)
      api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
      const user = userEvent.setup()
      render(review())
      await openMoreOptions(user)
      await user.click(await screen.findByTestId('grant-profile'))
      await user.click(await screen.findByRole('option', { name: /^collector$/i }))
      const trusted = await screen.findByRole('checkbox', {
        name: /trusted: its asset reports are accepted now/i,
      })
      expect(trusted).toBeChecked()
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
      await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
      expect(api.approve).toHaveBeenCalledWith(
        'p1',
        expect.objectContaining({ trusted: true, grant_profile: 'collector' })
      )
    })

    it('offers no Trusted box for a profile that receives credentials', async () => {
      perms.granted = new Set(setupPerms)
      const user = userEvent.setup()
      render(review())
      await openMoreOptions(user)
      await user.click(await screen.findByTestId('grant-profile'))
      await user.click(await screen.findByRole('option', { name: /authenticated/i }))
      expect(screen.queryByRole('checkbox', { name: /trusted/i })).toBeNull()
    })

    it('offers no Trusted box for a sensor-started code, without the widen permission, or on a re-pair', async () => {
      perms.granted = new Set(setupPerms)
      const { unmount } = render(review({ mode: 'forward', trust_eligible: false }))
      await screen.findByRole('radio', { name: '512, tiger, violet, anchor' })
      expect(screen.queryByRole('checkbox', { name: /trusted/i })).toBeNull()
      unmount()

      perms.granted = new Set(setupPerms.filter((p) => p !== 'sensors:grant:widen'))
      const second = render(review())
      await screen.findByRole('radio', { name: '512, tiger, violet, anchor' })
      expect(screen.queryByRole('checkbox', { name: /trusted/i })).toBeNull()
      second.unmount()

      perms.granted = new Set(setupPerms)
      render(review({ repair_sensor_id: 's9', repair_sensor_name: 'old' }))
      await screen.findByRole('radio', { name: '512, tiger, violet, anchor' })
      expect(screen.queryByTestId('approval-setup')).toBeNull()
    })

    it('needs the networks after an "internal networks" answer, and approves once they are named', async () => {
      perms.granted = new Set(setupPerms)
      api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
      const user = userEvent.setup()
      // The Add sensor answer was internal, with no networks typed yet.
      render(review({}, []))
      const networks = await screen.findByLabelText(/networks it scans/i)
      expect(networks).toHaveAttribute('aria-required', 'true')
      expect(screen.getByText(/approval creates their scan zone/i)).toBeInTheDocument()
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      const approve = screen.getByRole('button', { name: /^approve into acme$/i })
      expect(approve).toBeDisabled()
      await user.type(networks, '10.20.0.0/16')
      expect(approve).toBeEnabled()
      await user.click(approve)
      await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
      expect(api.approve.mock.calls[0][1].ranges).toEqual(['10.20.0.0/16'])
    })

    it('keeps the networks optional without an internal answer (another way in than Add sensor)', async () => {
      perms.granted = new Set(setupPerms)
      const user = userEvent.setup()
      render(review())
      const networks = await screen.findByLabelText(/networks it scans/i)
      expect(networks).not.toHaveAttribute('aria-required')
      await pick(user)
      await user.type(screen.getByLabelText('Authentication code'), '123456')
      expect(screen.getByRole('button', { name: /^approve into acme$/i })).toBeEnabled()
    })

    it('hides the networks without sensors:zones:write, and scope without scope:write', async () => {
      perms.granted = new Set(setupPerms.filter((p) => p !== 'sensors:zones:write'))
      const { unmount } = render(review({}, ['10.0.0.0/16']))
      await screen.findByRole('checkbox', { name: /trusted/i })
      expect(screen.queryByLabelText(/networks it scans/i)).toBeNull()
      unmount()

      perms.granted = new Set(setupPerms.filter((p) => p !== 'attack_surface:scope:write'))
      render(review({}, ['10.0.0.0/16']))
      expect(await screen.findByLabelText(/networks it scans/i)).toBeInTheDocument()
      expect(screen.queryByRole('checkbox', { name: /scope/i })).toBeNull()
    })
  })
})

describe('PairingReview opened for one purpose (preset)', () => {
  it('approves with the caller name, profile and integration, not the scanning defaults', async () => {
    perms.granted = new Set(['sensors:approve'])
    api.approve.mockResolvedValue({ status: 'approved', sensor_id: 's9' })
    const user = userEvent.setup()
    render(
      <PairingReview
        view={pendingView({ mode: 'reverse' }) as never}
        onApproved={onApproved}
        onDone={onClose}
        preset={{ name: 'Tenable.sc', profile: 'scan-connector', integration: 'tenable_sc' }}
      />
    )
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    expect(api.approve).toHaveBeenCalledWith(
      'p1',
      expect.objectContaining({
        name: 'Tenable.sc',
        grant_profile: 'scan-connector:tenable_sc',
      })
    )
  })
})

// A sensor being set up to bring in the results of an outside sensor: the
// review proposes that role, says what it allows, and leaves it changeable.
describe('approval for the external-scanning purpose', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    perms.granted = new Set(['sensors:pair', 'sensors:approve', 'sensors:grant:widen'])
    api.approve.mockResolvedValue({ ...pendingView(), status: 'approved', sensor_id: 's1' })
  })

  const review = (purpose?: 'external-scanning') => (
    <PairingReview
      view={pendingView({ mode: 'forward', trust_eligible: true }) as never}
      code="K7QM4ZTD"
      onApproved={onApproved}
      onDone={onClose}
      purpose={purpose}
    />
  )

  async function approveIt(user: ReturnType<typeof userEvent.setup>) {
    await pick(user)
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: /^approve into acme$/i }))
    await waitFor(() => expect(api.approve).toHaveBeenCalledTimes(1))
    return api.approve.mock.calls[0][1] as { grant_profile: string }
  }

  it('proposes collector:edge_sync and says what it allows', async () => {
    const user = userEvent.setup()
    render(review('external-scanning'))
    expect(await screen.findByTestId('approval-proposed-role')).toHaveTextContent(
      /outside sensor.*scans nothing/i
    )
    expect(screen.getByTestId('grant-profile')).toHaveTextContent(/collector/i)
    expect(api.approve).not.toHaveBeenCalled()
    expect((await approveIt(user)).grant_profile).toBe('collector:edge_sync')
  })

  it('lets the approver change the proposed role', async () => {
    const user = userEvent.setup()
    render(review('external-scanning'))
    await user.click(await screen.findByTestId('grant-profile'))
    await user.click(await screen.findByRole('option', { name: /endpoint/i }))
    expect(screen.queryByTestId('approval-proposed-role')).toBeNull()
    expect((await approveIt(user)).grant_profile).toBe('endpoint-agent')
  })

  it('proposes nothing when opened from anywhere else', async () => {
    const user = userEvent.setup()
    render(review())
    await screen.findByTestId('approval-starts-passive')
    expect(screen.queryByTestId('approval-proposed-role')).toBeNull()
    expect((await approveIt(user)).grant_profile).toBe('internal-network-scanner')
  })
})
