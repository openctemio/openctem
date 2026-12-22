import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

Element.prototype.scrollIntoView ??= () => {}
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

const checklists = vi.hoisted(() => ({
  defaults: { data: { template_ids: ['t-web', 't-api'] } } as { data?: unknown; error?: unknown },
  seen: [] as string[][],
  /** The organization's checklists; undefined while they are not loaded or cannot be read. */
  templates: undefined as undefined | { data: { id: string; name: string }[] },
}))
vi.mock('@/features/pentest/api/use-checklists', () => ({
  useChecklistTemplates: () => ({ data: checklists.templates }),
  useDefaultChecklistTemplates: (targets: string[]) => {
    checklists.seen.push(targets)
    return targets.length || checklists.defaults.error
      ? checklists.defaults
      : { data: { template_ids: [] } }
  },
}))
vi.mock('@/features/pentest/hooks/use-pentest-config', () => ({
  usePentestConfig: () => ({
    campaignTypes: [
      { value: 'web_app', label: 'Web application' },
      { value: 'api', label: 'API' },
      { value: 'acme_portal', label: 'Partner portal' },
    ],
  }),
}))

import { NewCampaignDialog } from '../new-campaign-dialog'
import { ApiClientError } from '@/lib/api/error-handler'

beforeEach(() => {
  create.mockReset()
  checklists.seen = []
  checklists.defaults = { data: { template_ids: ['t-web', 't-api'] } }
  checklists.templates = {
    data: [
      { id: 't-web', name: 'Web application checklist' },
      { id: 't-api', name: 'API checklist' },
    ],
  }
})

async function chooseType(name: RegExp | string) {
  await userEvent.click(screen.getByRole('combobox', { name: 'Type' }))
  await userEvent.click(await screen.findByRole('option', { name }))
}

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
  it('asks what to do and offers only the types that change something', async () => {
    open(['test', 'fix'])
    expect(screen.getAllByText('What do you want to do?').length).toBeGreaterThan(0)
    await userEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    const names = (await screen.findAllByRole('option')).map((o) => o.textContent)
    expect(names).toEqual([
      expect.stringContaining('Pentest'),
      expect.stringContaining('Red team'),
      expect.stringContaining('Vulnerability assessment'),
      expect.stringContaining('Cloud review'),
    ])
    for (const gone of ['Automated testing', 'Due diligence', 'Third-party review', 'Bug bounty'])
      expect(screen.queryByRole('option', { name: new RegExp(gone) })).toBeNull()
    await userEvent.keyboard('{Escape}')
    expect(screen.getByRole('combobox', { name: 'Type' })).toHaveTextContent('Pentest')
  })

  it('offers the Fix types for a Fix campaign', async () => {
    open(['test', 'fix'])
    await userEvent.click(screen.getByRole('radio', { name: /^Fix/ }))
    await userEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    const names = (await screen.findAllByRole('option')).map((o) => o.textContent)
    expect(names).toEqual([
      expect.stringContaining('Fix campaign'),
      expect.stringContaining('Emergency response'),
    ])
    expect(screen.getByLabelText('Due date')).toBeInTheDocument()
    expect(screen.queryByText('What is tested')).toBeNull()
  })

  it('leaves out the kind choice when the person may create one kind', () => {
    open(['fix'])
    expect(screen.queryByRole('radio', { name: /^Test/ })).toBeNull()
    expect(screen.getByRole('combobox', { name: 'Type' })).toHaveTextContent('Fix campaign')
  })

  it('starts on the kind of the list filter', () => {
    open(['test', 'fix'], 'fix')
    expect(screen.getByRole('combobox', { name: 'Type' })).toHaveTextContent('Fix campaign')
  })

  it('creates the chosen type with its name and dates, then opens it', async () => {
    create.mockResolvedValue('new-id')
    const { onCreated } = open(['test', 'fix'])
    await userEvent.click(screen.getByRole('radio', { name: /^Fix/ }))
    await chooseType(/Emergency response/)
    await userEvent.type(screen.getByLabelText('Name'), 'CVE response')
    await userEvent.type(screen.getByLabelText('Due date'), '2027-01-10')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(onCreated).toHaveBeenCalledWith('fix', 'new-id'))
    expect(create.mock.calls[0][0]).toMatchObject({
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

  it('no longer claims that scope and people come from the type', () => {
    open(['test'])
    expect(screen.queryByText(/use the type defaults/)).toBeNull()
  })

  it('asks what is tested with the organization’s own list and labels', () => {
    open(['test'])
    expect(screen.getByText('What is tested')).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'Web application' })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Partner portal' })).toBeInTheDocument()
  })

  it('sends the picked targets, so the checklists start', async () => {
    create.mockResolvedValue('new-id')
    open(['test'])
    await userEvent.type(screen.getByLabelText('Name'), 'Shop')
    await userEvent.click(screen.getByRole('checkbox', { name: 'Web application' }))
    await userEvent.click(screen.getByRole('checkbox', { name: 'API testing' }))
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(create).toHaveBeenCalled())
    expect(create.mock.calls[0][0]).toMatchObject({
      kind: 'test',
      type: 'pentest',
      targets: ['web_app', 'api'],
    })
  })

  it('sends no targets when none are picked', async () => {
    create.mockResolvedValue('new-id')
    open(['test'])
    await userEvent.type(screen.getByLabelText('Name'), 'Shop')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(create).toHaveBeenCalled())
    expect(create.mock.calls[0][0].targets ?? []).toEqual([])
  })

  it('says what the campaign starts with: the checklists of the targets, and the sharing level', async () => {
    open(['test'])
    expect(screen.getByText(/Starts with no checklists/)).toBeInTheDocument()
    checklists.defaults = { data: { template_ids: ['t-web', 't-api'] } }
    await userEvent.click(screen.getByRole('checkbox', { name: 'Web application' }))
    expect(checklists.seen.at(-1)).toEqual(['web_app'])
    const line = screen.getByTestId('new-campaign-starts-with')
    expect(line).toHaveTextContent('Web application checklist, API checklist')
    expect(line).toHaveTextContent('TLP:AMBER')
  })

  it('never says "no checklists" when some start but their names cannot be read', async () => {
    open(['test'])
    await userEvent.click(screen.getByRole('checkbox', { name: 'Web application' }))
    const line = screen.getByTestId('new-campaign-starts-with')
    for (const templates of [undefined, { data: [{ id: 'other', name: 'Other' }] }]) {
      checklists.templates = templates
      await userEvent.click(screen.getByRole('checkbox', { name: 'API testing' }))
      await userEvent.click(screen.getByRole('checkbox', { name: 'API testing' }))
      expect(line).not.toHaveTextContent(/no checklists/i)
      expect(line).toHaveTextContent('Starts with sharing level TLP:AMBER.')
    }
  })

  it('says "no checklists" only when the defaults really are empty', async () => {
    checklists.defaults = { data: { template_ids: [] } }
    open(['test'])
    await userEvent.click(screen.getByRole('checkbox', { name: 'Web application' }))
    expect(screen.getByTestId('new-campaign-starts-with')).toHaveTextContent(
      'Starts with no checklists. Sharing level TLP:AMBER.'
    )
  })

  it('leaves the checklists out of the line when they cannot be read, and Create still works', async () => {
    checklists.defaults = { error: new Error('x') }
    create.mockResolvedValue('new-id')
    open(['test'])
    await userEvent.click(screen.getByRole('checkbox', { name: 'Web application' }))
    const line = screen.getByTestId('new-campaign-starts-with')
    expect(line).not.toHaveTextContent(/checklist/i)
    expect(line).toHaveTextContent('TLP:AMBER')
    await userEvent.type(screen.getByLabelText('Name'), 'Shop')
    await userEvent.click(screen.getByRole('button', { name: 'Create' }))
    await waitFor(() => expect(create).toHaveBeenCalled())
  })

  it('shows no starts-with line for a Fix campaign', () => {
    open(['fix'])
    expect(screen.queryByTestId('new-campaign-starts-with')).toBeNull()
  })
})
