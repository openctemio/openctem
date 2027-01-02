import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

import type { Sensor } from '@/lib/api/sensor-types'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const perms = vi.hoisted(() => ({ write: true, revoke: true, delete: true }))
vi.mock('../../lib/use-sensor-action-perms', () => ({
  useSensorActionPerms: () => ({ ...perms, bearerKeys: true }),
}))

import { RemovedSensorsList } from '../removed-sensors-list'

const gone = {
  id: 's9',
  name: 'old-01',
  status: 'revoked',
  ip_address: '192.0.2.40',
  removed_at: '2026-11-02T08:00:00Z',
  removed_by_name: 'Alex Doe',
} as Sensor
const zones = [{ id: 'z', name: 'Saigon', sensor_ids: ['s9'] }]
const onView = vi.fn()
const onDelete = vi.fn()

const renderList = (sensors: Sensor[] = [gone]) =>
  render(
    <RemovedSensorsList
      sensors={sensors}
      zones={zones}
      now={Date.parse('2026-12-01T00:00:00Z')}
      onView={onView}
      onDelete={onDelete}
    />
  )

describe('RemovedSensorsList', () => {
  beforeEach(() => {
    perms.delete = true
    onView.mockClear()
    onDelete.mockClear()
  })

  it('says when each sensor was removed and by whom', () => {
    renderList()
    const table = screen.getByRole('table')
    for (const text of ['old-01', '192.0.2.40', 'Saigon', 'Removed', 'Nov 2, 2026', 'Alex Doe'])
      expect(table).toHaveTextContent(text)
  })

  it('deletes for good from the row, without opening the sensor', async () => {
    renderList()
    await userEvent.click(screen.getByRole('button', { name: 'Delete old-01 for good' }))
    expect(onDelete).toHaveBeenCalledWith(gone)
    expect(onView).not.toHaveBeenCalled()
  })

  it('has no delete button without the permission', () => {
    perms.delete = false
    renderList()
    expect(screen.queryByRole('button', { name: 'Delete old-01 for good' })).toBeNull()
  })

  it('says so when nothing was removed', () => {
    renderList([])
    expect(screen.getByText('No removed sensors')).toBeInTheDocument()
  })
})
