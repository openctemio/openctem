/**
 * My Work: persona tabs whose counts are the totals of the lists they open,
 * a review queue decided in place, next steps on an empty queue, and entry
 * to triage mode. The API is mocked at the hooks; the API side is covered by
 * finding_approval_queue_db_test.go and findings_quick_views_db_test.go.
 */

import type { OwnedAssetCount } from '../components/owned-assets-link'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { TooltipProvider } from '@/components/ui/tooltip'
import en from '@/lib/i18n/dictionaries/en/myWork.json'
import enFindings from '@/lib/i18n/dictionaries/en/findings.json'
import viDict from '@/lib/i18n/dictionaries/vi/myWork.json'

const search = { value: '' }
const myTasks: { count: number | undefined } = { count: 5 }
const replace = vi.fn()
const push = vi.fn()
const perms = new Set<string>()
let locale = 'en'
let phone = false

const VIEWS = [
  { key: 'needs_triage', count: 9, params: 'status=new&informational=false' },
  { key: 'my_queue', count: 7, params: 'state=open&related_to=me&informational=false' },
  { key: 'accepted_expiring', count: 3, params: 'status=accepted&acceptance_expires_at_lte=P30D' },
  { key: 'my_team', count: 23, params: 'state=open&related_to=my_team&informational=false' },
  {
    key: 'my_due_soon',
    count: 4,
    params: 'state=open&related_to=me&sla_deadline_lte=P3D&informational=false',
  },
  {
    key: 'my_accepted_expiring',
    count: 1,
    params: 'status=accepted&acceptance_expires_at_lte=P30D&related_to=me',
  },
]
const quickViews = { data: { views: VIEWS, include_informational: false } as unknown }
const emptyQueue = (_params?: string, _sort?: string, _enabled?: boolean) => ({
  data: { data: [] as unknown[], total: 0 },
  error: undefined,
  isLoading: false,
  mutate: vi.fn(),
})
const findingQueue = vi.fn(emptyQueue)
let approvalRows: unknown[] = []
const approvalQueue = vi.fn((_queue: string, _perPage: number) => ({
  data: {
    data: approvalRows,
    total: approvalRows.length,
    queue_counts: { review: approvalRows.length, requested: 2 },
  },
  error: undefined,
  isLoading: false,
  mutate: vi.fn(),
}))
type ChecklistRow = {
  campaign_id: string
  campaign_name: string
  checklist_id: string
  checklist_name: string
  items_left: number
}
let checklistRows: ChecklistRow[] = []
let checklistsPending = false
let checklistsError: Error | undefined
const assignedChecklists = vi.fn((_enabled: boolean) => ({
  data:
    checklistsPending || checklistsError
      ? undefined
      : { data: checklistRows, total: checklistRows.length },
  error: checklistsError,
  mutate: vi.fn(),
}))
const startSession = vi.fn()
const approveTrigger = vi.fn()
const rejectTrigger = vi.fn()

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push, replace }),
  useSearchParams: () => new URLSearchParams(search.value),
  usePathname: () => '/my-work',
}))
vi.mock('@/components/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}))
vi.mock('@/context/i18n-provider', async () => {
  // The app's translator (plurals included) over the real catalogs.
  const { translate } = await vi.importActual<typeof import('@/lib/i18n')>('@/lib/i18n')
  return {
    useTranslation: () => ({
      locale,
      t: (k: string, fb?: string, vars?: Record<string, string | number>) => {
        const dict = {
          ...(enFindings as Record<string, string>),
          ...((locale === 'vi' ? viDict : en) as Record<string, string>),
        }
        return translate(dict, k, typeof fb === 'string' ? fb : undefined, vars, locale)
      },
    }),
  }
})
vi.mock('@/context/permission-provider', () => ({
  usePermissions: () => ({ hasPermission: (p: string) => perms.has(p) }),
}))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => phone }))
vi.mock('@/hooks/use-display-user', () => ({ useDisplayUser: () => ({ id: 'me' }) }))
vi.mock('@/hooks/use-dynamic-badges', () => ({ refreshPendingApprovalCount: vi.fn() }))
let quickViewsError: Error | undefined
const askedViews = vi.fn()
vi.mock('@/features/findings/api/use-quick-views', () => ({
  useFindingQuickViews: (_enabled: boolean, _practice?: string, keys?: readonly string[]) => {
    askedViews(keys)
    return {
      data: quickViewsError ? undefined : quickViews.data,
      error: quickViewsError,
      isLoading: false,
      mutate: vi.fn(),
    }
  },
}))
vi.mock('@/features/my-work/api/use-my-work', () => ({
  useFindingQueue: (p?: string, s?: string, e?: boolean) => findingQueue(p, s, e),
  useApprovalQueue: (q: string, n: number) => approvalQueue(q, n),
  useAssignedChecklists: (e: boolean) => assignedChecklists(e),
}))
vi.mock('@/features/findings/lib/triage-session', async (orig) => ({
  ...(await orig<object>()),
  startSession: (...a: unknown[]) => startSession(...a),
}))
vi.mock('@/features/findings/api/use-findings-api', async (orig) => ({
  ...(await orig<object>()),
  useApproveStatus: () => ({ trigger: approveTrigger, isMutating: false }),
  useRejectApproval: () => ({ trigger: rejectTrigger, isMutating: false }),
}))
vi.mock('@/features/remediation-hub/components/my-tasks-queue', () => ({
  MyTasksQueue: () => <p>tasks queue</p>,
  useMyTaskCount: (enabled: boolean) => (enabled ? myTasks.count : undefined),
}))
vi.mock('@/features/findings/components/priority-class-badge', () => ({
  PriorityClassBadge: ({
    priorityClass,
    showWord,
  }: {
    priorityClass: string
    showWord?: boolean
  }) => <span data-testid="priority">{showWord ? `${priorityClass} word` : priorityClass}</span>,
}))
vi.mock('@/features/findings/components/approval-finding-summary', () => ({
  ApprovalFindingSummary: ({ findingTitle }: { findingTitle?: string }) => <p>{findingTitle}</p>,
}))

const THREE: OwnedAssetCount = { total: 3, capped: false }
const ownedCount = vi.fn((_enabled: boolean): OwnedAssetCount | undefined => THREE)
vi.mock('../components/owned-assets-link', async (orig) => ({
  ...(await orig<object>()),
  useOwnedAssetCount: (enabled: boolean) => ownedCount(enabled),
}))

import { MyWorkPage } from '../components/my-work-page'

const renderPage = () =>
  render(
    <TooltipProvider>
      <MyWorkPage />
    </TooltipProvider>
  )

const request = (over: Record<string, unknown> = {}) => ({
  id: 'r1',
  tenant_id: 't',
  finding_id: 'f1',
  finding_title: 'Remote code execution in edge proxy',
  requested_status: 'accepted',
  requested_by: 'u2',
  requested_by_name: 'Linh',
  justification: 'WAF rule blocks the path',
  status: 'pending',
  created_at: '2026-10-25T08:00:00Z',
  expires_at: '2027-01-23T08:00:00Z',
  approvals_required: 1,
  approvals_collected: 0,
  finding: { severity: 'critical', kev: true, epss: 0.42, asset_name: 'edge-proxy' },
  changed_since_request: ['kev'],
  ...over,
})

describe('My Work page', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    findingQueue.mockImplementation(emptyQueue)
    ownedCount.mockImplementation(() => THREE)
    search.value = ''
    locale = 'en'
    approvalRows = []
    checklistRows = []
    checklistsPending = false
    checklistsError = undefined
    perms.clear()
    perms.add('pentest:campaigns:read')
    perms.add('pentest:findings:write')
    perms.add('findings:approve')
    perms.add('findings:remediation:read')
    perms.add('findings:status')
  })

  it('links to the assets the person owns from the page header', () => {
    renderPage()
    const header = document.querySelector('[data-slot="page-header"]') as HTMLElement
    expect(header).toBeTruthy()
    const link = within(header).getByRole('link', { name: /Assets I own/ })
    expect(link.getAttribute('href')).toBe('/assets?owned_by=me')
    // Not a tab: the tab row is unchanged.
    expect(screen.queryByRole('tab', { name: /Assets I own/ })).toBeNull()
  })

  it("reads the owned asset count only after the page's own content", () => {
    // The open queue's rows are still on their way: no count read yet.
    findingQueue.mockImplementation(() => ({
      data: undefined as unknown as { data: unknown[]; total: number },
      error: undefined,
      isLoading: true,
      mutate: vi.fn(),
    }))
    ownedCount.mockImplementation(() => undefined)
    const { rerender } = renderPage()
    expect(ownedCount).toHaveBeenCalled()
    expect(ownedCount.mock.calls.every(([enabled]) => enabled === false)).toBe(true)
    expect(screen.queryByRole('link', { name: /Assets I own/ })).toBeNull()

    // The rows arrived: the count read may start, and stays on.
    findingQueue.mockImplementation(() => ({
      data: { data: [], total: 0 },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    }))
    ownedCount.mockImplementation(() => THREE)
    rerender(
      <TooltipProvider>
        <MyWorkPage />
      </TooltipProvider>
    )
    expect(ownedCount.mock.calls.at(-1)?.[0]).toBe(true)
  })

  describe('with no tab in the address', () => {
    const onlyTasks = () => {
      quickViews.data = {
        views: VIEWS.map((v) => ({ ...v, count: 0 })),
        include_informational: false,
      }
      approvalQueue.mockReturnValue({
        data: { data: [], total: 0, queue_counts: { review: 0, requested: 0 } },
        error: undefined,
        isLoading: false,
        mutate: vi.fn(),
      })
      myTasks.count = 74
    }
    const restore = () => {
      quickViews.data = { views: VIEWS, include_informational: false }
      approvalQueue.mockReset()
      myTasks.count = 5
    }
    const original = approvalQueue.getMockImplementation()!
    const selected = () =>
      screen.getAllByRole('tab').find((t) => t.getAttribute('aria-selected') === 'true')!
        .textContent

    it('opens the first tab with something in it', () => {
      onlyTasks()
      try {
        renderPage()
        expect(selected()).toBe('My tasks74')
        expect(screen.getByText('tasks queue')).toBeInTheDocument()
      } finally {
        restore()
        approvalQueue.mockImplementation(original)
      }
    })

    it('opens Assigned to me when it holds only checklist rows', () => {
      onlyTasks()
      checklistRows = [
        {
          campaign_id: 'c1',
          campaign_name: 'Order system assessment',
          checklist_id: 'l1',
          checklist_name: 'Web checks',
          items_left: 12,
        },
      ]
      try {
        renderPage()
        expect(selected()).toBe('Assigned to me1')
        expect(screen.getByRole('link', { name: /Checklist, 12 items left/ })).toBeTruthy()
      } finally {
        restore()
        approvalQueue.mockImplementation(original)
      }
    })

    it('keeps a named tab and offers the tasks from its empty queue', () => {
      onlyTasks()
      search.value = 'tab=assigned'
      try {
        renderPage()
        expect(selected()).toBe('Assigned to me0')
        fireEvent.click(screen.getByRole('button', { name: /Open my 74 tasks/ }))
        expect(replace).toHaveBeenCalledWith('/my-work?tab=tasks', { scroll: false })
      } finally {
        restore()
        approvalQueue.mockImplementation(original)
      }
    })

    it('shows no empty queue while a count is still on its way', () => {
      onlyTasks()
      myTasks.count = undefined
      try {
        renderPage()
        expect(screen.queryByRole('button', { name: /Open all findings/ })).toBeNull()
        expect(screen.queryByRole('link', { name: /Open all findings/ })).toBeNull()
      } finally {
        restore()
        approvalQueue.mockImplementation(original)
      }
    })
  })

  const oneChecklist: ChecklistRow = {
    campaign_id: 'c1',
    campaign_name: 'Order system assessment',
    checklist_id: 'l1',
    checklist_name: 'Web checks',
    items_left: 12,
  }
  const checklistList = () => screen.queryByRole('list', { name: /checklist|kiểm tra/i })

  it("adds one row per checklist with items left, opening the person's own", () => {
    checklistRows = [oneChecklist]
    renderPage()
    const link = within(checklistList()!).getByRole('link', { name: /Checklist, 12 items left/ })
    expect(link.textContent).toContain('Order system assessment, Web checks')
    // The checklist name tells two rows of a campaign apart: it wraps on a
    // phone and is never cut off.
    expect(within(link).getByText(/Web checks/).className).not.toContain('truncate')
    expect(link.getAttribute('href')).toBe(
      '/campaigns/c1?view=checklist&checklist=l1&assignee=mine&result=untested'
    )
    expect(assignedChecklists).toHaveBeenLastCalledWith(true)
    // No findings, but not "nothing to do": one quiet line, no big empty box.
    expect(screen.queryByText('Nothing is assigned to you')).toBeNull()
    const line = screen.getByText('No findings are assigned to you')
    expect(line.tagName).toBe('P')
    expect(screen.queryByRole('button', { name: /^Next:/ })).toBeNull()
  })

  it('gives each checklist of a campaign its own row and figure', () => {
    checklistRows = [
      oneChecklist,
      { ...oneChecklist, checklist_id: 'l2', checklist_name: 'API checks', items_left: 1 },
    ]
    renderPage()
    const links = within(checklistList()!).getAllByRole('link')
    expect(links.map((l) => l.getAttribute('href'))).toEqual([
      expect.stringContaining('checklist=l1'),
      expect.stringContaining('checklist=l2'),
    ])
    expect(links[1].textContent).toContain('Checklist, 1 item left')
  })

  it('draws the rows and the findings together, so nothing moves when the rows arrive', () => {
    checklistsPending = true
    renderPage()
    expect(screen.queryByRole('button', { name: /Overdue or due in 72 hours/ })).toBeNull()
    expect(screen.queryByText('Nothing is assigned to you')).toBeNull()
    expect(document.querySelector('[aria-busy="true"]')).toBeTruthy()
  })

  it('writes the row in Vietnamese', () => {
    locale = 'vi'
    checklistRows = [oneChecklist]
    renderPage()
    expect(within(checklistList()!).getByRole('link').textContent).toContain(
      'Danh sách kiểm tra, còn 12 mục'
    )
  })

  it('has no checklist row when nothing is assigned', () => {
    renderPage()
    expect(checklistList()).toBeNull()
    expect(screen.getByText('Nothing is assigned to you')).toBeTruthy()
    expect(screen.getByRole('button', { name: /^Next:/ })).toBeTruthy()
  })

  const assignedTab = () => screen.getByRole('tab', { name: /Assigned to me/ }).textContent

  it('counts the checklist rows, not their items, in Assigned to me on every tab', () => {
    checklistRows = [oneChecklist, { ...oneChecklist, checklist_id: 'l2' }]
    for (const at of ['', 'due=72h', 'tab=team']) {
      search.value = at
      const view = renderPage()
      // 7 findings and 2 checklists, the same rows the inbox summary's total counts.
      expect(assignedTab()).toBe('Assigned to me9')
      view.unmount()
    }
  })

  it('shows no Assigned to me number while the checklist count is unknown', () => {
    checklistsPending = true
    const view = renderPage()
    expect(assignedTab()).toBe('Assigned to me…')
    view.unmount()

    checklistsPending = false
    checklistsError = new Error('boom')
    renderPage()
    expect(assignedTab()).toBe('Assigned to me')
  })

  it('reads no checklist rows for someone who may not record results', () => {
    checklistRows = [oneChecklist]
    perms.delete('pentest:campaigns:read')
    renderPage()
    expect(assignedChecklists).toHaveBeenLastCalledWith(false)
    expect(checklistList()).toBeNull()

    perms.add('pentest:campaigns:read')
    perms.delete('pentest:findings:write')
    renderPage()
    expect(assignedChecklists).toHaveBeenLastCalledWith(false)

    // Off Assigned to me the count is still read, and no row is drawn.
    perms.add('pentest:findings:write')
    search.value = 'tab=team'
    renderPage()
    expect(assignedChecklists).toHaveBeenLastCalledWith(true)
    expect(checklistList()).toBeNull()
  })

  it('shows the persona tabs with the counts of the lists they open', () => {
    renderPage()
    const tabs = screen.getAllByRole('tab').map((t) => t.textContent)
    expect(tabs).toEqual([
      'Assigned to me7',
      'My team23',
      'Awaiting my review0',
      'Requested by me2',
      'Acceptances expiring1',
      'My tasks5',
    ])
    // Assigned to me lists the my_queue view's own params, nearest SLA first.
    const [params, sort, enabled] = findingQueue.mock.calls.at(-1)!
    expect(params).toBe('state=open&related_to=me&informational=false')
    expect(sort).toMatch(/^sla_deadline/)
    expect(enabled).toBe(true)
  })

  it('leaves out Awaiting my review without findings:approve and My tasks without remediation read', () => {
    perms.delete('findings:approve')
    perms.delete('findings:remediation:read')
    search.value = 'tab=review'
    renderPage()
    const tabs = screen.getAllByRole('tab').map((t) => t.textContent ?? '')
    expect(tabs.some((t) => t.startsWith('Awaiting my review'))).toBe(false)
    expect(tabs.some((t) => t.startsWith('My tasks'))).toBe(false)
    // The URL's tab is not theirs: the first tab opens instead.
    expect(screen.getByRole('tab', { name: /Assigned to me/ })).toHaveAttribute(
      'aria-selected',
      'true'
    )
    // Only the requested queue is asked for (its counts).
    expect(approvalQueue.mock.calls.every(([q]) => q === 'requested')).toBe(true)
  })

  it('narrows Assigned to me to findings due in 72 hours with the quick chip', () => {
    renderPage()
    fireEvent.click(screen.getByRole('button', { name: /Overdue or due in 72 hours\s*4/ }))
    expect(replace).toHaveBeenCalledWith('/my-work?due=72h', { scroll: false })

    search.value = 'due=72h'
    renderPage()
    const [params] = findingQueue.mock.calls.at(-1)!
    expect(params).toBe('state=open&related_to=me&sla_deadline_lte=P3D&informational=false')
  })

  it('names the due-soon filter in full on a phone too, not as a bare timer and count', () => {
    phone = true
    try {
      renderPage()
      const chip = screen.getByRole('button', { name: /Overdue or due in 72 hours\s*4/ })
      expect(chip.textContent).toContain('Overdue or due in 72 hours')
    } finally {
      phone = false
    }
  })

  it('shows the priority class alone in the table, so the Status column is never cut at tablet width', () => {
    const empty = {
      data: { data: [] as unknown[], total: 0 },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    }
    findingQueue.mockReturnValue({
      data: {
        data: [
          {
            id: 'f1',
            title: 'Open redirect',
            priority_class: 'P2',
            severity: 'high',
            status: 'new',
          },
        ],
        total: 1,
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    try {
      renderPage()
      const cells = screen.queryAllByTestId('priority')
      expect(cells.length).toBeGreaterThan(0)
      expect(cells.every((c) => c.textContent === 'P2')).toBe(true)
    } finally {
      findingQueue.mockReturnValue(empty)
    }
  })

  it('opens My team with its own view and links View all to the same list', async () => {
    search.value = 'tab=team'
    findingQueue.mockReturnValue({
      data: {
        data: [{ id: 'f9', title: 'Outdated OpenSSL', severity: 'high', status: 'confirmed' }],
        total: 23,
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    renderPage()
    expect(findingQueue.mock.calls.at(-1)![0]).toBe(
      'state=open&related_to=my_team&informational=false'
    )
    // View all is the queue's one secondary action: a named icon button at
    // the toolbar's end (the More menu with its only item).
    await userEvent.click(screen.getByRole('button', { name: 'More for this queue' }))
    const viewAll = await screen.findByRole('menuitem', { name: 'View all' })
    await userEvent.click(viewAll)
    const href = viewAll.getAttribute('href')
    if (href) expect(href).toBe('/findings?state=open&related_to=my_team')
    else expect(push).toHaveBeenCalledWith('/findings?state=open&related_to=my_team')
    // The count shows once, on the selected tab. Nothing sits on a title row
    // of its own: the hint is an info mark in the toolbar, and Refresh with
    // the read time is the caption under the list.
    expect(screen.queryByTestId('my-work-title-row')).toBeNull()
    expect(document.querySelector('[data-slot="list-count"]')).toBeNull()
    expect(screen.getByRole('tab', { name: /My team/ })).toHaveTextContent('My team23')
    expect(screen.queryByText('My groups')).toBeNull()
    expect(document.querySelector('[data-slot="locked-chip"]')).toBeNull()
    const caption = screen.getByTestId('my-work-caption')
    expect(within(caption).getByRole('button', { name: 'Refresh' })).toBeInTheDocument()
    expect(within(caption).getByText('Top 1 of 23')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About this list' })).toBeInTheDocument()
  })

  it('lists requests awaiting my review with what changed, decided in place', async () => {
    search.value = 'tab=review'
    approvalRows = [request()]
    renderPage()
    expect(approvalQueue).toHaveBeenCalledWith('review', 25)
    const row = screen.getByRole('listitem', { name: /Risk acceptance: Remote code execution/ })
    expect(within(row).getByText('Changed since the request: now in CISA KEV')).toBeInTheDocument()
    expect(within(row).getByText('90 days')).toBeInTheDocument()
    expect(within(row).getByText('edge-proxy')).toBeInTheDocument()
    // The short label beside it never breaks over two lines ("Tài sản" did).
    expect(within(row).getByText('Asset')).toHaveClass('whitespace-nowrap', 'shrink-0')
    expect(within(row).getByText('Requested by Linh')).toBeInTheDocument()
    expect(screen.getByText(/Four-eyes/)).toBeInTheDocument()

    // The shared queue decision: outline buttons named with their finding, the
    // sign-in step said on Approve; no filled button in the row.
    const approve = within(row).getByRole('button', {
      name: 'Approve Remote code execution in edge proxy',
    })
    expect(approve).toHaveAttribute('data-variant', 'outline')
    expect(approve).toHaveAccessibleDescription(
      'You confirm your sign-in before the approval is saved.'
    )
    expect(
      within(row).getByRole('button', { name: 'Reject Remote code execution in edge proxy' })
    ).toBeVisible()
    expect(row.querySelector('[data-slot=button][data-variant=default]')).toBeNull()
    fireEvent.click(approve)
    const dialog = await screen.findByRole('alertdialog')
    approveTrigger.mockResolvedValue({ status: 'approved' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await vi.waitFor(() => expect(approveTrigger).toHaveBeenCalledTimes(1))
  })

  it('Enter on Approve is the button, not the row: it never opens the finding', async () => {
    search.value = 'tab=review'
    approvalRows = [request()]
    push.mockClear()
    renderPage()
    const row = screen.getByRole('listitem', { name: /Risk acceptance: Remote code execution/ })
    fireEvent.keyDown(within(row).getByRole('button', { name: /^Approve / }), { key: 'Enter' })
    expect(push).not.toHaveBeenCalled()
    fireEvent.keyDown(row, { key: 'Enter' })
    expect(push).toHaveBeenCalledWith('/findings/f1')
  })

  it('never offers a decision on my own request', () => {
    search.value = 'tab=review'
    approvalRows = [request({ requested_by: 'me' })]
    renderPage()
    const row = screen.getByRole('listitem')
    expect(within(row).queryByRole('button', { name: /Approve/ })).toBeNull()
    expect(within(row).getByText(/Your request: another person decides/)).toBeInTheDocument()
  })

  it('moves with j and k and rejects with r, asking for a reason', async () => {
    search.value = 'tab=review'
    approvalRows = [
      request(),
      request({ id: 'r2', finding_id: 'f2', finding_title: 'Path traversal' }),
    ]
    renderPage()
    const rows = screen.getAllByRole('listitem')
    rows[0].focus()
    fireEvent.keyDown(rows[0], { key: 'j' })
    expect(document.activeElement).toBe(rows[1])
    fireEvent.keyDown(rows[1], { key: 'r' })
    const dialog = await screen.findByRole('dialog')
    const reject = within(dialog).getByRole('button', { name: 'Reject' })
    expect(reject).toBeDisabled()
    fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'needs a fix date' } })
    rejectTrigger.mockResolvedValue({})
    fireEvent.click(reject)
    await vi.waitFor(() =>
      expect(rejectTrigger).toHaveBeenCalledWith({ reason: 'needs a fix date' })
    )
  })

  it('offers the next step on an empty review queue', () => {
    search.value = 'tab=review'
    renderPage()
    expect(screen.getByText('Nothing waits on you')).toBeInTheDocument()
    fireEvent.click(
      screen.getByRole('button', { name: 'Next: review 4 findings overdue or due in 72 hours' })
    )
    expect(replace).toHaveBeenCalledWith('/my-work?due=72h', { scroll: false })
  })

  it('enters triage mode on the Needs triage view', async () => {
    // The queue has a row (Triage these shows on a queue with rows); set here
    // so the test does not depend on what an earlier test left in the mock.
    findingQueue.mockReturnValue({
      data: {
        data: [{ id: 'f9', title: 'Outdated OpenSSL', severity: 'high', status: 'new' }],
        total: 1,
      },
      error: undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    renderPage()
    // One main action per screen: the queue's Triage these is filled; there is no page-level Triage.
    expect(screen.getByRole('button', { name: 'Triage these' })).toHaveAttribute(
      'data-variant',
      'default'
    )
    // The page has no second triage button: everything new is under More.
    expect(screen.queryByRole('button', { name: /^Triage\s*9$/ })).toBeNull()
    expect(
      screen
        .getAllByRole('button')
        .filter((b) => b.getAttribute('data-variant') === 'default')
        .map((b) => b.textContent)
    ).toEqual(['Triage these'])
    await userEvent.click(screen.getByRole('button', { name: 'More for this queue' }))
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Triage 9 new findings' }))
    expect(startSession).toHaveBeenCalledWith(
      'status=new&informational=false',
      '/findings?status=new&state=all',
      'needs_triage'
    )
    expect(push).toHaveBeenCalledWith(expect.stringMatching(/^\/findings\/triage\?status=new/))
  })

  it('keeps the header, the tabs and the toolbar in place while the counts load', () => {
    const loaded = quickViews.data
    quickViews.data = undefined
    try {
      renderPage()
      // Each finding tab holds its count's place; the loaded ones show theirs.
      expect(screen.getByRole('tab', { name: /Assigned to me/ })).toHaveTextContent(
        'Assigned to me…'
      )
      expect(screen.getByRole('tab', { name: /My tasks/ })).toHaveTextContent('My tasks5')
      expect(screen.getByRole('button', { name: 'More for this queue' })).toBeDisabled()
    } finally {
      quickViews.data = loaded
    }
  })

  it('hides triage without findings:status', () => {
    perms.delete('findings:status')
    renderPage()
    expect(screen.queryByRole('button', { name: /^Triage/ })).toBeNull()
  })

  it('reads in Vietnamese', () => {
    locale = 'vi'
    renderPage()
    expect(screen.getByRole('heading', { name: 'Việc của tôi' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: /Chờ tôi duyệt/ })).toBeInTheDocument()
  })

  it('asks only for the views the page uses', () => {
    renderPage()
    expect(askedViews).toHaveBeenLastCalledWith([
      'my_queue',
      'my_team',
      'my_due_soon',
      'my_accepted_expiring',
      'needs_triage',
      'accepted_expiring',
    ])
  })

  const row = { id: 'f1', title: 'Open redirect', severity: 'high', status: 'new' }
  const oneRow = {
    data: { data: [row] as unknown[], total: 1 },
    error: undefined,
    isLoading: false,
    mutate: vi.fn(),
  }

  it('shows the list and no number at all when the counts did not come in time', () => {
    const loaded = quickViews.data
    quickViews.data = {
      views: VIEWS.map(({ key, params }) => ({ key, params })),
      include_informational: false,
    }
    findingQueue.mockReturnValue(oneRow)
    try {
      renderPage()
      expect(screen.getAllByText('Open redirect').length).toBeGreaterThan(0)
      // No number, not 0 and not a waiting mark.
      for (const name of ['Assigned to me', 'My team', 'Acceptances expiring']) {
        const tab = screen.getByRole('tab', { name: new RegExp(name) })
        expect(tab.textContent).toBe(name)
      }
      expect(findingQueue.mock.calls.at(-1)![0]).toBe(
        'state=open&related_to=me&informational=false'
      )
      // The due soon filter still works; it just has no figure.
      expect(screen.getByRole('button', { name: /Overdue or due in 72 hours/ }).textContent).toBe(
        'Overdue or due in 72 hours'
      )
    } finally {
      quickViews.data = loaded
      findingQueue.mockReturnValue(emptyQueue())
    }
  })

  it('lists my findings when the counts failed altogether', () => {
    quickViewsError = new Error('503')
    findingQueue.mockReturnValue(oneRow)
    try {
      renderPage()
      expect(screen.getAllByText('Open redirect').length).toBeGreaterThan(0)
      const [params, , enabled] = findingQueue.mock.calls.at(-1)!
      expect(params).toBe('state=open&related_to=me')
      expect(enabled).toBe(true)
      expect(screen.getByRole('tab', { name: /Assigned to me/ }).textContent).toBe('Assigned to me')
      expect(screen.queryByRole('alert')).toBeNull()
      expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull()
    } finally {
      quickViewsError = undefined
      findingQueue.mockReturnValue(emptyQueue())
    }
  })

  it('shows the error when the list itself failed', () => {
    findingQueue.mockReturnValue({
      data: undefined as unknown as { data: unknown[]; total: number },
      error: new Error('boom') as unknown as undefined,
      isLoading: false,
      mutate: vi.fn(),
    })
    try {
      renderPage()
      expect(screen.getByRole('button', { name: /try again|retry/i })).toBeTruthy()
    } finally {
      findingQueue.mockReturnValue(emptyQueue())
    }
  })
})
