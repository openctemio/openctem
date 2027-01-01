import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { Sensor } from '@/lib/api/sensor-types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const api = vi.hoisted(() => ({
  pause: vi.fn(async () => ({})),
  remove: vi.fn(async () => ({})),
  deleteForGood: vi.fn(async () => undefined),
}))
const perms = vi.hoisted(() => ({ write: true, revoke: true, delete: true }))

vi.mock('../../lib/use-sensor-action-perms', () => ({
  useSensorActionPerms: () => ({ ...perms, bearerKeys: true }),
}))
vi.mock('@/lib/api/sensor-hooks', () => ({
  usePauseSensor: () => ({ trigger: api.pause, isMutating: false }),
  useRevokeSensor: () => ({ trigger: api.remove, isMutating: false }),
  useDeleteRemovedSensor: () => ({ trigger: api.deleteForGood, isMutating: false }),
  invalidateSensorsCache: vi.fn(async () => undefined),
}))

import { SensorLifecycleDialogs, type SensorLifecycleAction } from '../sensor-lifecycle-dialogs'

const NOW = new Date('2026-12-01T10:00:00Z').getTime()
const seen = new Date(NOW - 10_000).toISOString()
const sensor = (id: string, extra: Partial<Sensor> = {}) =>
  ({
    id,
    name: id,
    status: 'active',
    hostname: `${id}.example.com`,
    last_seen_at: seen,
    ...extra,
  }) as Sensor

const one = sensor('ha-noi-02')
const other = sensor('ha-noi-01')
const zones = [{ id: 'z', name: 'Hanoi', sensor_ids: ['ha-noi-01', 'ha-noi-02'] }]

function renderDialogs(action: SensorLifecycleAction) {
  const onActionChange = vi.fn()
  const view = render(
    <SensorLifecycleDialogs
      action={action}
      onActionChange={onActionChange}
      fleet={[one, other]}
      zones={zones}
      now={NOW}
    />
  )
  return { onActionChange, ...view }
}

beforeEach(() => {
  Object.assign(perms, { write: true, revoke: true, delete: true })
  for (const fn of Object.values(api)) fn.mockClear()
})

describe('Pause dialog', () => {
  it('says what happens to jobs and who scans instead, and pauses with no end time', async () => {
    const user = userEvent.setup()
    const { onActionChange } = renderDialogs({ kind: 'pause', sensors: [one] })
    const dialog = screen.getByRole('dialog', { name: 'Pause ha-noi-02?' })
    expect(
      within(dialog).getByText('It takes no new jobs. The running job finishes.')
    ).toBeInTheDocument()
    expect(within(dialog).getByText('ha-noi-01 still scans zone Hanoi.')).toBeInTheDocument()
    expect(within(dialog).getByRole('radio', { name: 'When I resume it' })).toBeChecked()
    // Said before anyone confirms: a long pause can lose the sensor's own reports.
    expect(
      within(dialog).getByText(
        'Reports a sensor makes on its own wait on its host, up to 1 GiB. When that is full, new ones are not kept.'
      )
    ).toBeInTheDocument()

    await user.type(
      within(dialog).getByRole('textbox', { name: 'Reason, others will see it' }),
      '  disk swap '
    )
    await user.click(within(dialog).getByRole('button', { name: 'Pause' }))
    expect(api.pause).toHaveBeenCalledWith({ id: 'ha-noi-02', reason: 'disk swap' })
    expect(onActionChange).toHaveBeenCalledWith(null)
  })

  it('sends the chosen end time and refuses one in the past', async () => {
    const user = userEvent.setup()
    renderDialogs({ kind: 'pause', sensors: [one] })
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('radio', { name: 'Resume by itself at' }))
    const when = within(dialog).getByLabelText('Date and time it resumes')
    const go = within(dialog).getByRole('button', { name: 'Pause' })
    expect(go).toBeDisabled()
    await user.type(when, '2020-01-01T08:00')
    expect(go).toBeDisabled()
    expect(within(dialog).getByText('Choose a time in the future.')).toBeInTheDocument()
    await user.clear(when)
    await user.type(when, '2027-06-01T08:00')
    await user.click(go)
    expect(api.pause).toHaveBeenCalledWith({
      id: 'ha-noi-02',
      until: new Date('2027-06-01T08:00').toISOString(),
    })
  })

  it('offers removal for a stolen key, only to someone who may remove', async () => {
    const user = userEvent.setup()
    const { onActionChange, unmount } = renderDialogs({ kind: 'pause', sensors: [one] })
    await user.click(screen.getByRole('button', { name: 'Key stolen? Revoke it instead.' }))
    expect(onActionChange).toHaveBeenCalledWith({ kind: 'remove', sensors: [one] })
    unmount()
    Object.assign(perms, { write: false, revoke: false })
    renderDialogs({ kind: 'pause', sensors: [one] })
    expect(screen.queryByRole('button', { name: 'Key stolen? Revoke it instead.' })).toBeNull()
  })
})

describe('Remove dialog', () => {
  it('needs no typing, then shows how to clean the host', async () => {
    const user = userEvent.setup()
    const { onActionChange } = renderDialogs({ kind: 'remove', sensors: [one] })
    const dialog = screen.getByRole('alertdialog', { name: 'Remove ha-noi-02?' })
    expect(
      within(dialog).getByText(/Its key is cancelled now and can never be used again/)
    ).toBeInTheDocument()
    expect(within(dialog).queryByRole('textbox')).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Remove' }))
    expect(api.remove).toHaveBeenCalledWith('ha-noi-02')

    const done = await screen.findByRole('dialog', { name: 'Removed ha-noi-02' })
    expect(within(done).getByText(/still on ha-noi-02.example.com/)).toBeInTheDocument()
    expect(within(done).getByRole('region', { name: 'Remove command' })).toHaveTextContent(
      'docker rm -f openctem-sensor'
    )
    await user.click(within(done).getByRole('button', { name: 'Done' }))
    expect(onActionChange).toHaveBeenCalledWith(null)
  })

  it('offers Pause beside it', async () => {
    const user = userEvent.setup()
    const { onActionChange } = renderDialogs({ kind: 'remove', sensors: [one] })
    await user.click(screen.getByRole('button', { name: 'Pause it' }))
    expect(onActionChange).toHaveBeenCalledWith({ kind: 'pause', sensors: [one] })
    expect(api.remove).not.toHaveBeenCalled()
  })

  it('does not offer Pause to someone who may only remove', () => {
    perms.write = false
    renderDialogs({ kind: 'remove', sensors: [one] })
    expect(screen.queryByRole('button', { name: 'Pause it' })).toBeNull()
  })

  it('removes each sensor of a selection', async () => {
    const user = userEvent.setup()
    renderDialogs({ kind: 'remove', sensors: [one, other] })
    const dialog = screen.getByRole('alertdialog', { name: 'Remove 2 sensors?' })
    await user.click(within(dialog).getByRole('button', { name: 'Remove' }))
    expect(api.remove.mock.calls.map((c) => c[0 as never])).toEqual(['ha-noi-02', 'ha-noi-01'])
  })
})

describe('Delete for good', () => {
  it('asks for the name before it deletes a removed sensor', async () => {
    const user = userEvent.setup()
    renderDialogs({ kind: 'delete', sensor: sensor('old-01', { status: 'revoked' }) })
    const dialog = screen.getByRole('alertdialog', { name: 'Delete old-01 for good?' })
    expect(
      within(dialog).getByText('Its job history is lost. Findings stay. This cannot be undone.')
    ).toBeInTheDocument()
    const go = within(dialog).getByRole('button', { name: 'Delete for good' })
    expect(go).toBeDisabled()
    await user.type(within(dialog).getByRole('textbox'), 'old-01')
    await user.click(go)
    expect(api.deleteForGood).toHaveBeenCalledWith('old-01')
  })
})
