/**
 * A task row says where its findings are (the server's `place`), so tasks
 * with the same title can be told apart. The row never invents a place: with
 * none from the server it looks as before. The description is shown as text.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'

const s = vi.hoisted(() => ({ rows: [] as unknown[] }))

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/my-work',
  useSearchParams: () => new URLSearchParams(),
}))
vi.mock('../api/use-remediation-hub', () => ({
  useTasks: () => ({
    data: { data: s.rows, total: s.rows.length, page: 1, per_page: 15 },
    isLoading: false,
    mutate: vi.fn(),
  }),
}))

import { PlanPhoneCard } from '../components/fix-plan'
import { MyTasksQueue } from '../components/my-tasks-queue'
import { TaskDescription, TaskPlace } from '../components/task-bits'
import { TaskCard, TaskPhoneCard } from '../components/tasks-view'
import type { RemediationTask, TaskPlaceInfo } from '../api/types'

const base = {
  id: 't1',
  title: 'Rotate the leaked key',
  action_title: 'Rotate the key',
  state: 'open',
  deadline: '2099-01-01T00:00:00Z',
  deadline_source: 'member',
  counts: {
    total: 1,
    open: 1,
    in_progress: 0,
    fix_applied: 0,
    closed: 0,
    verified: 0,
    related: 0,
    risk_points: 4,
  },
}
const inCode: TaskPlaceInfo = {
  asset_name: 'payments-api',
  file_path: 'src/auth/token.ts',
  line: 42,
  assets: 1,
  files: 1,
}
const task = (place?: TaskPlaceInfo) => ({ ...base, place }) as unknown as RemediationTask

const line = () => document.querySelector('[data-slot="task-place"]')

describe('TaskPlace', () => {
  it.each([
    ['one finding in code', inCode, 'payments-api, src/auth/token.ts:42'],
    [
      'a finding on a host',
      { asset_name: 'web-01.example.test', assets: 1, files: 0 },
      'web-01.example.test',
    ],
    [
      'many files of one asset',
      { asset_name: 'payments-api', assets: 1, files: 4 },
      'payments-api, 4 files',
    ],
    [
      'many assets',
      { asset_name: 'web-01.example.test', assets: 40, files: 0 },
      'web-01.example.test and 39 other assets',
    ],
    ['a file at the root', { ...inCode, file_path: '.env', line: 0 }, 'payments-api, .env'],
  ])('says %s', (_name, place, want) => {
    render(<TaskPlace place={place} />)
    expect(line()?.textContent).toBe(want)
  })

  it('says nothing without a place', () => {
    const { container } = render(<TaskPlace />)
    expect(container).toBeEmptyDOMElement()
  })

  it('keeps the file name when the path is cut', () => {
    render(<TaskPlace place={inCode} />)
    expect(document.querySelector('[data-slot="task-place-file"]')?.textContent).toBe('token.ts:42')
  })

  // A space at the end of a cut span is not drawn, so the gap after the comma
  // has to be a margin: without it the row reads "payments-api,src".
  it('keeps a gap between the repository and its file', () => {
    render(<TaskPlace place={inCode} />)
    const [head] = Array.from(line()?.children ?? [])
    expect(head.className).toContain('me-1')
  })

  // A repository name cut while there is room, or before the folders are, makes
  // rows of different repositories look the same.
  it('cuts the folders before the repository name, and neither while there is room', () => {
    render(<TaskPlace place={inCode} />)
    const [head, dir] = Array.from(line()?.children ?? [])
    expect(head.className).not.toMatch(/max-w-\[|\bshrink-0\b/)
    expect(head.className).toContain('truncate')
    expect(dir.className).toContain('shrink-[999]')
  })

  it('says a key looks like a sample, without hiding the place', () => {
    render(<TaskPlace place={{ ...inCode, sample_key: true }} />)
    expect(screen.getByText('Looks like a sample key')).toBeInTheDocument()
    expect(line()?.textContent).toContain('src/auth/token.ts:42')
  })
})

describe('where a task is, on the rows and cards', () => {
  beforeEach(() => {
    s.rows = []
  })

  it.each([
    ['the phone card', () => <TaskPhoneCard task={task(inCode)} owner="Sam" />],
    ['the board card', () => <TaskCard task={task(inCode)} owner="Sam" />],
    [
      'the fix plan phone card',
      () => <PlanPhoneCard row={{ task: task(inCode), rank: 1 }} onOpen={() => {}} />,
    ],
  ])('is on %s', (_name, card) => {
    render(card())
    expect(line()?.textContent).toBe('payments-api, src/auth/token.ts:42')
  })

  it('takes the place of the fix name in My Work', () => {
    s.rows = [task(inCode)]
    render(<MyTasksQueue />)
    expect(line()?.textContent).toBe('payments-api, src/auth/token.ts:42')
    expect(screen.queryByText('Rotate the key')).not.toBeInTheDocument()
  })

  it('leaves the fix name when the server gives no place', () => {
    s.rows = [task()]
    render(<MyTasksQueue />)
    expect(line()).toBeNull()
    expect(screen.getByText('Rotate the key')).toBeInTheDocument()
  })
})

describe('TaskDescription', () => {
  it('shows the description as text, never as markup', () => {
    const { container } = render(<TaskDescription text={'<img src=x onerror=alert(1)> call Hoa'} />)
    expect(screen.getByText('<img src=x onerror=alert(1)> call Hoa')).toBeInTheDocument()
    expect(container.querySelector('img')).toBeNull()
  })

  it('shows nothing for an empty description', () => {
    const { container } = render(<TaskDescription text="  " />)
    expect(container).toBeEmptyDOMElement()
  })
})
