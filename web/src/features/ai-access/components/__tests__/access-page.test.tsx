import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import { beforeAll, beforeEach, describe, expect, it, vi, onTestFinished } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

const get = vi.fn()
const patch = vi.fn()
const success = vi.fn()
const failure = vi.fn()
vi.mock('@/lib/api/client', () => ({
  get: (...a: unknown[]) => get(...a),
  patch: (...a: unknown[]) => patch(...a),
}))
vi.mock('sonner', () => ({
  toast: { success: (...a: unknown[]) => success(...a), error: (...a: unknown[]) => failure(...a) },
}))
vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/settings/ai/access',
  useSearchParams: () => new URLSearchParams(window.location.search),
}))
let mayChange = true
vi.mock('@/lib/permissions', async (real) => ({
  ...(await real<typeof import('@/lib/permissions')>()),
  useCanMutate: () => mayChange,
  useHasPermission: () => true,
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'me' }))

const { AIAccessPage } = await import('../access-page')
const { NoAIAccess } = await import('../no-ai-access')

const LIST = '/api/v1/organization/settings/ai/access'
const person = (id: string, over = {}) => ({
  kind: 'person',
  id,
  name: `Person ${id}`,
  email: `${id}@example.com`,
  active: true,
  role: 'use',
  added_by: 'An Example',
  added_at: '2026-12-18T08:00:00Z',
  ...over,
})
const group = (id: string, over = {}) => ({
  kind: 'group',
  id,
  name: `Group ${id}`,
  members: 14,
  active: true,
  role: 'work',
  ...over,
})

let rows: unknown[] = []
let total = 0
let recent: unknown[] = []
let candidates: unknown[] = []
let missing: unknown[] = []
let may = 'work'
let own: unknown = {}
beforeAll(() => {
  Element.prototype.scrollIntoView ??= () => {}
  Element.prototype.hasPointerCapture ??= () => false
})
beforeEach(() => {
  vi.clearAllMocks()
  window.history.replaceState(null, '', '/settings/ai/access')
  mayChange = true
  recent = []
  candidates = []
  missing = []
  may = 'work'
  patch.mockResolvedValue({ changed: 1 })
  get.mockImplementation(async (url: string) => {
    if (url.startsWith(`${LIST}/recent-users`)) return { data: recent }
    if (url.startsWith(`${LIST}/candidates`)) return { data: candidates, total: candidates.length }
    if (url.startsWith(`${LIST}/not-listed`)) return { data: missing, total: missing.length }
    if (url === '/api/v1/me/ai-access') return own
    if (url.startsWith(LIST))
      return { data: rows, total, page: 1, per_page: 50, missing_from_list: missing.length, may }
    throw new Error(`no route ${url}`)
  })
})
const list = (r: unknown[], n = r.length) => {
  rows = r
  total = n
}
const show = (ui = <AIAccessPage />) =>
  render(<SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>{ui}</SWRConfig>)
const press = async (name: RegExp | string, within_: HTMLElement = document.body) =>
  userEvent.click(await within(within_).findByRole('button', { name }))

describe('who can use AI', () => {
  it('nobody yet: one sentence, and the button stays in the head', async () => {
    list([])
    show()
    expect(
      await screen.findByText('Nobody can use AI yet, owners and administrators included')
    ).toBeInTheDocument()
    expect(screen.getAllByRole('button', { name: 'Add people or groups' })).toHaveLength(1)
  })

  it('the button works while the list is read and does not move when it is empty', async () => {
    list([])
    let answer = () => {}
    const read = get.getMockImplementation()!
    get.mockImplementation(async (url: string) => {
      if (url.startsWith(`${LIST}?`)) await new Promise<void>((done) => (answer = done))
      return read(url)
    })
    show()
    const button = await screen.findByRole('button', { name: 'Add people or groups' })
    await userEvent.click(button)
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    answer()
    expect(
      await screen.findByText('Nobody can use AI yet, owners and administrators included')
    ).toBeInTheDocument()
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(button).toBeInTheDocument()
  })

  it('after an upgrade: offers who used AI lately, none of them ticked', async () => {
    list([])
    recent = [
      { id: 'a', name: 'Person a', email: 'a@example.com' },
      { id: 'b', name: 'Person b', email: 'b@example.com' },
    ]
    show()
    expect(await screen.findByText(/^2 people used AI in the last 30 days/)).toBeInTheDocument()
    await press('Choose from these people')
    const dialog = await screen.findByRole('dialog')
    const boxes = await within(dialog).findAllByRole('checkbox')
    boxes.forEach((b) => expect(b).not.toBeChecked())
    expect(within(dialog).getByRole('button', { name: 'Add' })).toBeDisabled()
    await userEvent.click(boxes[1])
    await press('Add 1', dialog)
    expect(patch).toHaveBeenCalledWith(LIST, {
      role: 'use',
      entries: [{ kind: 'person', id: 'b' }],
    })
    await waitFor(() => expect(success).toHaveBeenCalledWith('1 person added'))
  })

  it('a row says whom a group holds and how else a person has AI', async () => {
    list([
      group('g', { directory: true }),
      person('p', { external: true, through: [{ id: 'g', name: 'Group g', role: 'work' }] }),
    ])
    show()
    expect(await screen.findByText('14 members, from the company directory')).toBeInTheDocument()
    expect(
      screen.getByText('p@example.com, from outside the organization, also through Group g')
    ).toBeInTheDocument()
  })

  it('removing says that a group still gives AI, and waits for the yes', async () => {
    list([person('p', { through: [{ id: 'g', name: 'Group g', role: 'work' }] })])
    show()
    await press('Actions for Person p')
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Remove' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(
      within(dialog).getByText('Person p can still use AI through Group g.')
    ).toBeInTheDocument()
    expect(patch).not.toHaveBeenCalled()
    await press('Remove', dialog)
    expect(patch).toHaveBeenCalledWith(LIST, {
      role: 'none',
      entries: [{ kind: 'person', id: 'p' }],
    })
  })

  // The server keeps a second role that nothing reads yet (specs/ai-access-list.md, R1).
  it('offers no role that does nothing, and leaves a stored one as it is', async () => {
    list([person('p', { role: 'work' }), group('g')])
    candidates = [person('q', { role: 'none' })]
    show()
    await screen.findByText('Person p')
    expect(screen.queryByText(/work by itself/i)).toBeNull()
    expect(screen.queryByText('AI role')).toBeNull()
    expect(screen.queryByRole('combobox', { name: /AI role/ })).toBeNull()
    await userEvent.click(await screen.findByRole('checkbox', { name: /Person p/ }))
    expect(await screen.findByRole('button', { name: 'Remove' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Change AI role' })).toBeNull()
    await press('Add people or groups')
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).queryByRole('radio')).toBeNull()
    expect(within(dialog).queryByText(/work by itself/i)).toBeNull()
    await userEvent.click(await within(dialog).findByRole('checkbox', { name: /Person q/ }))
    await press('Add 1', dialog)
    expect(patch).toHaveBeenCalledTimes(1)
    expect(patch).toHaveBeenCalledWith(LIST, {
      role: 'use',
      entries: [{ kind: 'person', id: 'q' }],
    })
  })

  it('a link that filters by the hidden role shows the whole list', async () => {
    window.history.replaceState(null, '', '/settings/ai/access?role=work')
    list([person('p')])
    show()
    await screen.findByText('Person p')
    expect(get.mock.calls.some(([url]) => String(url).includes('role='))).toBe(false)
  })

  it('everything the search finds: sends the search and the number, not the rows', async () => {
    list([person('p'), person('q')], 860)
    patch.mockRejectedValue(new ApiClientError('changed', 'AI_ACCESS_COUNT_CHANGED', 409))
    show()
    await screen.findByText('Person q')
    await userEvent.click(await screen.findByRole('checkbox', { name: /all/i }))
    await press(/860/)
    await press('Remove')
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByText('Remove 860 people and groups from the list?')).toBeVisible()
    await press('Remove', dialog)
    expect(patch).toHaveBeenCalledWith(LIST, { role: 'none', matching: {}, expected: 860 })
    await waitFor(() => expect(failure).toHaveBeenCalled())
    expect(failure.mock.calls[0][0]).toMatch(/nothing was changed/)
  })

  it('who may only read is not offered the people who used AI lately', async () => {
    mayChange = false
    list([])
    recent = [{ id: 'a', name: 'Person a', email: 'a@example.com' }]
    show()
    expect(
      await screen.findByText('Nobody can use AI yet, owners and administrators included')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Choose from these people' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Add people or groups' })).toBeNull()
    expect(get.mock.calls.some(([url]) => String(url).includes('/recent-users'))).toBe(false)
  })

  it('a row says the role, and what the person can use AI for', async () => {
    const role = (id: string, name: string, slug = id) => ({ id, name, slug, is_system: false })
    list([
      person('p', {
        can_give_findings: true,
        roles: [role('r1', 'SOC analyst'), role('r2', 'Lead')],
      }),
      person('q', { can_give_findings: false, roles: [role('r3', 'Auditor')] }),
      group('g'),
    ])
    show()
    const row = (name: string) => screen.getByText(name).closest('tr')!
    await screen.findByText('Person p')
    expect(within(row('Person p')).getByText('SOC analyst, Lead')).toBeInTheDocument()
    expect(within(row('Person p')).getByText('Findings, chat, own AI app')).toBeInTheDocument()
    expect(within(row('Person q')).getByText('Chat and own AI app only')).toBeInTheDocument()
    expect(within(row('Person q')).getByRole('link', { name: 'See role' })).toHaveAttribute(
      'href',
      '/settings/roles?role=r3'
    )
    expect(within(row('Group g')).getByText("Depends on each person's role")).toBeInTheDocument()
    expect(within(row('Group g')).queryByRole('link')).toBeNull()
  })

  it('on a phone the role and what AI is used for stand on their own lines', async () => {
    const width = window.innerWidth
    onTestFinished(() => {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: width })
    })
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 390 })
    list([group('g')])
    show()
    await screen.findAllByText('Group g')
    const card = document.querySelector<HTMLElement>('[data-slot="person-card-facts"]')!
    expect(within(card).getByText('Different roles')).toBeInTheDocument()
    expect(within(card).getByText("Depends on each person's role")).toBeInTheDocument()
  })

  it('says who has the role and is missing, and offers exactly them, none ticked', async () => {
    list([person('p')])
    missing = [
      { id: 'a', name: 'Person a', email: 'a@example.com' },
      { id: 'b', name: 'Person b', email: 'b@example.com' },
    ]
    show()
    expect(
      await screen.findByText(
        '2 people have a role that lets them give findings to AI but are not on this list.'
      )
    ).toBeInTheDocument()
    await press('See 2 people')
    const dialog = await screen.findByRole('dialog')
    const boxes = await within(dialog).findAllByRole('checkbox')
    boxes.forEach((b) => expect(b).not.toBeChecked())
    await userEvent.click(within(dialog).getByRole('checkbox', { name: /Person b/ }))
    await press('Add 1', dialog)
    expect(patch).toHaveBeenCalledWith(LIST, {
      role: 'use',
      entries: [{ kind: 'person', id: 'b' }],
    })
  })

  it('a link from a role offers the people of that role', async () => {
    window.history.replaceState(null, '', '/settings/ai/access?missing=r1')
    list([person('p')])
    missing = [{ id: 'a', name: 'Person a', email: 'a@example.com' }]
    show()
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByRole('checkbox', { name: /Person a/ })).toBeInTheDocument()
    expect(get).toHaveBeenCalledWith(`${LIST}/not-listed?role=r1`)
  })

  it('who chooses but has no AI themselves takes people off and adds nobody', async () => {
    may = 'none'
    missing = [{ id: 'a', name: 'Person a', email: 'a@example.com' }]
    list([person('p')])
    show()
    expect(
      await screen.findByText(
        'You are not on this list, so you can take people off but add nobody.'
      )
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add people or groups' })).toBeNull()
    expect(screen.queryByRole('button', { name: /^See / })).toBeNull()
    expect(screen.getByRole('button', { name: 'Actions for Person p' })).toBeInTheDocument()
  })

  it('who may only read changes nothing', async () => {
    mayChange = false
    list([person('p')])
    show()
    expect(await screen.findByText('Person p')).toBeInTheDocument()
    expect(screen.queryByRole('checkbox')).toBeNull()
    expect(screen.queryByRole('combobox', { name: /AI role of/ })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Add people or groups' })).toBeNull()
  })

  it('the picker: on the list already cannot be ticked; a directory group is explained', async () => {
    list([person('p')])
    candidates = [group('g', { role: 'none', directory: true }), person('p')]
    show()
    await screen.findByText('Person p')
    await press('Add people or groups')
    const dialog = await screen.findByRole('dialog')
    const boxes = await within(dialog).findAllByRole('checkbox')
    expect(boxes[1]).toBeDisabled()
    expect(within(dialog).queryByText(/company directory decides/)).toBeNull()
    await userEvent.click(boxes[0])
    expect(within(dialog).getByText(/company directory decides/)).toBeInTheDocument()
  })

  it.each([
    [['p'], '1 person added'],
    [['g', 'h'], '2 groups added'],
    [['p', 'g'], '2 people and groups added'],
  ])('the message after adding %j says who', async (ids, says) => {
    list([])
    candidates = [person('p'), group('g'), group('h')].map((e) => ({ ...e, role: 'none' }))
    patch.mockResolvedValue({ changed: ids.length })
    show()
    await press('Add people or groups')
    const dialog = await screen.findByRole('dialog')
    for (const id of ids) {
      const name = id === 'p' ? /Person p/ : new RegExp(`Group ${id}`)
      await userEvent.click(await within(dialog).findByRole('checkbox', { name }))
    }
    await press(`Add ${ids.length}`, dialog)
    await waitFor(() => expect(success).toHaveBeenCalledWith(says))
  })
})

describe('you cannot use AI yet', () => {
  it('names whom to ask', async () => {
    own = { role: 'none', can_change: false, ask: ['An Example', 'Binh Example'] }
    show(<NoAIAccess />)
    expect(
      await screen.findByText('Ask one of them for it: An Example, Binh Example.')
    ).toBeInTheDocument()
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('an administrator takes it for themselves', async () => {
    own = { role: 'none', can_change: true }
    show(<NoAIAccess />)
    await press('Assign to me')
    expect(patch).toHaveBeenCalledWith(LIST, {
      role: 'use',
      entries: [{ kind: 'person', id: 'me' }],
    })
  })
})
