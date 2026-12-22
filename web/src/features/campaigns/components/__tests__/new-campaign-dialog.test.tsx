import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const create = vi.hoisted(() => vi.fn())
vi.mock('../../api/campaigns-api', async (orig) => ({
  ...(await orig<typeof import('../../api/campaigns-api')>()),
  createCampaign: create,
}))

import { NewCampaignDialog } from '../new-campaign-dialog'
import { ApiClientError } from '@/lib/api/error-handler'

beforeEach(() => create.mockReset())

function open(kinds: ('test' | 'fix')[], initialKind?: 'test' | 'fix') {
  const onCreated = vi.fn()
  const onOpenChange = vi.fn()
  render(
    <NewCampaignDialog
      open
      onOpenChange={onOpenChange}
      kinds={kinds}
      initialKind={initialKind}
      onCreated={onCreated}
    />
  )
  return { onCreated, onOpenChange }
}

describe('NewCampaignDialog', () => {
  it('asks what to do and lists the types of the chosen kind', async () => {
    open(['test', 'fix'])
    expect(screen.getAllByText('What do you want to do?').length).toBeGreaterThan(0)
    expect(screen.getByRole('radio', { name: /Red team/ })).toBeInTheDocument()
    expect(screen.queryByRole('radio', { name: /Emergency response/ })).toBeNull()
    await userEvent.click(screen.getByRole('radio', { name: /^Fix/ }))
    expect(screen.getByRole('radio', { name: /Emergency response/ })).toBeInTheDocument()
    expect(screen.queryByRole('radio', { name: /Red team/ })).toBeNull()
    expect(screen.getByLabelText('Due date')).toBeInTheDocument()
  })

  it('leaves out the kind choice when the person may create one kind', () => {
    open(['fix'])
    expect(screen.queryByRole('radio', { name: /^Test/ })).toBeNull()
    expect(screen.getByRole('radio', { name: /Fix campaign/ })).toBeChecked()
  })

  it('starts on the kind of the list filter', () => {
    open(['test', 'fix'], 'fix')
    expect(screen.getByRole('radio', { name: /Fix campaign/ })).toBeChecked()
  })

  it('creates the chosen type with its name and dates, then opens it', async () => {
    create.mockResolvedValue('new-id')
    const { onCreated } = open(['test', 'fix'])
    await userEvent.click(screen.getByRole('radio', { name: /^Fix/ }))
    await userEvent.click(screen.getByRole('radio', { name: /Emergency response/ }))
    await userEvent.type(screen.getByLabelText('Name'), 'CVE response')
    await userEvent.type(screen.getByLabelText('Due date'), '2027-01-10')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(onCreated).toHaveBeenCalledWith('fix', 'new-id'))
    expect(create).toHaveBeenCalledWith({
      kind: 'fix',
      type: 'emergency',
      name: 'CVE response',
      start: '',
      end: '2027-01-10',
    })
  })

  it('says what is missing when the name is empty, and keeps Create pressable', async () => {
    const { onCreated } = open(['test'])
    const createBtn = screen.getByRole('button', { name: 'Create' })
    expect(createBtn).toBeEnabled()
    await userEvent.click(createBtn)
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter a name for the campaign.')
    expect(screen.getByLabelText('Name')).toHaveAttribute('aria-invalid', 'true')
    expect(create).not.toHaveBeenCalled()
    expect(onCreated).not.toHaveBeenCalled()
    await userEvent.type(screen.getByLabelText('Name'), 'Edge apps')
    expect(screen.queryByText('Enter a name for the campaign.')).toBeNull()
  })

  it('does not create when the end is before the start', async () => {
    open(['test'])
    await userEvent.type(screen.getByLabelText('Name'), 'Edge apps')
    await userEvent.type(screen.getByLabelText('Start date'), '2027-01-10')
    await userEvent.type(screen.getByLabelText('End date'), '2027-01-01')
    expect(screen.getByText('Pick a date on or after the start.')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(create).not.toHaveBeenCalled()
  })

  it('says why a create failed, above the buttons, and stays open', async () => {
    create.mockRejectedValueOnce(new ApiClientError('type is not a test type', 'BAD_REQUEST', 400))
    const { onCreated } = open(['test'])
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Edge apps' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/type is not a test type|Could not/)
    expect(onCreated).not.toHaveBeenCalled()
  })
})
