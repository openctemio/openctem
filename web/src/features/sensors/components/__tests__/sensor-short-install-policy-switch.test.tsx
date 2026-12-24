import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

const perms = vi.hoisted(() => ({ granted: new Set<string>() }))
const api = vi.hoisted(() => ({
  policy: {} as { short_install_allowed?: boolean },
  set: vi.fn(),
  mutate: vi.fn(async () => undefined),
}))

vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (k: string) => k }),
}))
vi.mock('@/lib/permissions', () => ({
  Permission: {
    SensorsRead: 'sensors:read',
    SensorsGrantNarrow: 'sensors:grant:narrow',
    SensorsGrantWiden: 'sensors:grant:widen',
  },
  useHasPermission: (p: string) => perms.granted.has(p),
}))
vi.mock('@/lib/api/sensor-pairing-hooks', () => ({
  useSensorIdentityPolicy: () => ({ data: api.policy, mutate: api.mutate, isLoading: false }),
  setSensorIdentityPolicy: api.set,
}))

import { SensorShortInstallPolicySwitch } from '../sensor-short-install-policy-switch'

const theSwitch = () => screen.getByRole('switch', { name: 'sensors.shortPolicy.label' })

describe('SensorShortInstallPolicySwitch', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.set.mockResolvedValue({})
    api.policy = { short_install_allowed: true }
  })

  it('is on by default, and turning it off is one click for who may narrow', async () => {
    perms.granted = new Set(['sensors:read', 'sensors:grant:narrow'])
    api.policy = {}
    render(<SensorShortInstallPolicySwitch />)
    expect(theSwitch()).toBeChecked()
    await userEvent.click(theSwitch())
    await waitFor(() => expect(api.set).toHaveBeenCalledWith({ short_install_allowed: false }))
  })

  it('turning it on again needs the widening permission and asks first', async () => {
    perms.granted = new Set(['sensors:read', 'sensors:grant:narrow'])
    api.policy = { short_install_allowed: false }
    const { unmount } = render(<SensorShortInstallPolicySwitch />)
    expect(theSwitch()).toBeDisabled()
    unmount()
    perms.granted = new Set(['sensors:read', 'sensors:grant:widen'])
    render(<SensorShortInstallPolicySwitch />)
    await userEvent.click(theSwitch())
    expect(api.set).not.toHaveBeenCalled()
    await userEvent.click(
      await screen.findByRole('button', { name: 'confirm.sensorShortInstall.btn' })
    )
    await waitFor(() => expect(api.set).toHaveBeenCalledWith({ short_install_allowed: true }))
  })
})
