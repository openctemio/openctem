/**
 * The page over a small in-memory server. Numbers are the scenarios of
 * server/docs/specs/ai-knowledge-workspace.md.
 */
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'
import type { Ref } from 'react'
import { useImperativeHandle, useRef, useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import '@/components/document-workspace/lib/__tests__/blob-array-buffer'
import { ApiClientError } from '@/lib/api/error-handler'

import type { CodeEditorHandle } from '@/components/document-workspace/code-editor'
import { keepCopy } from '@/components/document-workspace/lib/unsaved-copy'
import type {
  KnowledgeFileDetail,
  KnowledgeSource,
  KnowledgeVersion,
} from '../../api/use-ai-knowledge'

/** Holds the editor back, as a slow connection does. */
const late = vi.hoisted(() => ({ on: false, show: () => {} }))
const access = vi.hoisted(() => ({ manage: true }))
const server = vi.hoisted(() => ({
  sources: [] as KnowledgeSource[],
  files: [] as (KnowledgeFileDetail & { texts?: Record<string, string> })[],
  calls: [] as { method: string; url: string; body?: unknown }[],
  fail: null as null | ((method: string, url: string, body: unknown) => unknown),
}))

vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<object>()),
  useHasPermission: (p: string) => (String(p).includes('manage') ? access.manage : true),
}))
vi.mock('@/context/tenant-provider', () => ({
  useCurrentTenantId: () => 't1',
  useTenant: () => ({ currentTenant: { id: 't1' } }),
}))
vi.mock('@/hooks/use-my-user-id', () => ({ useMyUserId: () => 'me' }))
vi.mock('@/features/access-control/api/use-groups', () => ({
  useGroups: () => ({
    groups: [{ id: 'g1', name: 'Infrastructure', is_active: true }],
    isLoading: false,
  }),
}))
vi.mock('@/features/ai-triage/api/use-ai-agents', () => ({ useAIAgents: () => ({ data: [] }) }))
vi.mock('next/dynamic', () => ({
  default: () => {
    function Late(props: Parameters<typeof Field>[0]) {
      const [here, setHere] = useState(!late.on)
      late.show = () => setHere(true)
      return here ? <Field {...props} /> : null
    }
    function Field({
      initialText,
      onChange,
      label,
      placeholder,
      ref,
    }: {
      initialText: string
      onChange: (v: string) => void
      label: string
      placeholder?: string
      ref?: Ref<Partial<CodeEditorHandle>>
    }) {
      const [value, setValue] = useState(initialText)
      const now = useRef({ value, onChange })
      now.current = { value, onChange }
      const put = (v: string) => {
        setValue(v)
        now.current.onChange(v)
      }
      useImperativeHandle(
        ref,
        () => ({
          text: () => now.current.value,
          replaceAll: put,
          focus: () => {},
          goToLine: () => {},
          scroller: () => null,
        }),
        []
      )
      return (
        <textarea
          aria-label={label}
          placeholder={placeholder}
          value={value}
          onChange={(e) => put(e.target.value)}
        />
      )
    }
    return Late
  },
}))
vi.mock('@/components/ui/markdown-editor', () => ({
  MarkdownPreview: ({ content }: { content: string }) => <div data-testid="preview">{content}</div>,
}))

const BASE = '/api/v1/ai/knowledge'

function answer(method: string, url: string, body?: unknown): unknown {
  server.calls.push({ method, url, body })
  const failed = server.fail?.(method, url, body)
  if (failed) throw failed
  const path = url.replace(BASE, '')
  const b = body as Record<string, unknown>
  if (path === '/sources' && method === 'GET') return { data: server.sources }
  if (path === '/sources' && method === 'POST') {
    const s = source('s-new', { name: String(b.name), status: 'pending' })
    server.sources = [...server.sources, s]
    return s
  }
  if (/^\/sources\/[^/]+\/readers$/.test(path))
    return { data: [{ id: 'a1', name: 'Triage helper' }] }
  if (path.startsWith('/files?') || (path === '/files' && method === 'GET')) {
    const q = decodeURIComponent(/q=([^&]*)/.exec(path)?.[1] ?? '').toLowerCase()
    return {
      data: server.files.filter((f) => f.title.toLowerCase().includes(q)),
      max_bytes: 262144,
    }
  }
  if (path === '/files' && method === 'POST') {
    const f = file(`f${server.files.length + 1}`, {
      source_id: String(b.source_id),
      title: String(b.title),
      draft: {
        hidden: false,
        mine: true,
        revision: 1,
        title: String(b.title),
        text: String(b.text),
        updated_at: NOW,
      },
    })
    server.files = [...server.files, f]
    return { file_id: f.id, revision: 1, bytes: 1 }
  }
  const [, id, tail = ''] = /^\/files\/([^/]+)(.*)$/.exec(path) ?? []
  const f = server.files.find((x) => x.id === id)
  if (!f) throw new ApiClientError('Not found', 'NOT_FOUND', 404)
  if (tail === '/draft' && method === 'PUT') {
    const revision = Number(b.revision) + 1
    f.draft = {
      hidden: false,
      mine: true,
      revision,
      title: String(b.title),
      text: String(b.text),
      updated_at: NOW,
    }
    return { file_id: id, revision, bytes: 1 }
  }
  if (tail === '/versions' && method === 'POST') {
    f.waiting = version(9)
    f.draft = undefined
    return f
  }
  const ver = /^\/versions\/(.+)$/.exec(tail)?.[1]
  if (ver)
    return {
      id: ver,
      version: 1,
      title: f.title,
      text: f.texts?.[ver] ?? 'text in use',
      digest: `d-${ver}`,
    }
  return { ...f }
}

vi.mock('@/lib/api/client', () => ({
  get: async (u: string) => answer('GET', u),
  post: async (u: string, b: unknown) => answer('POST', u, b),
  put: async (u: string, b: unknown) => answer('PUT', u, b),
  patch: async (u: string, b: unknown) => answer('PATCH', u, b),
  del: async (u: string) => answer('DELETE', u),
}))

const NOW = '2026-12-01T10:42:00Z'
const source = (id: string, over: Partial<KnowledgeSource> = {}) =>
  ({
    id,
    name: id,
    description: '',
    visibility: 'organization',
    data_class: 'internal',
    status: 'approved',
    team_ids: [],
    documents: 0,
    pending_documents: 0,
    ...over,
  }) as KnowledgeSource
const version = (n: number, over: Partial<KnowledgeVersion> = {}) =>
  ({
    id: `v${n}`,
    version: n,
    title: 'x.md',
    status: 'approved',
    quarantined: false,
    bytes: 10,
    created_at: NOW,
    author: { id: 'u2', name: 'Lê Hà' },
    ...over,
  }) as KnowledgeVersion
const file = (
  id: string,
  over: Partial<KnowledgeFileDetail> & { texts?: Record<string, string> } = {}
) =>
  ({
    id,
    source_id: 's1',
    title: `${id}.md`,
    can_approve: false,
    versions: [],
    ...over,
  }) as KnowledgeFileDetail

import { KnowledgeWorkspace } from '../knowledge-workspace'

function open(search = '') {
  window.history.replaceState(null, '', `/settings/ai/knowledge${search}`)
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <KnowledgeWorkspace />
    </SWRConfig>
  )
}
const sent = (method: string, part: string) =>
  server.calls.filter((c) => c.method === method && c.url.includes(part))
const editor = () => screen.findByRole('textbox', { name: 'Text' })

describe('knowledge workspace', () => {
  beforeEach(() => {
    localStorage.clear()
    access.manage = true
    late.on = false
    server.sources = [source('s1', { name: 'Payments' })]
    server.files = []
    server.calls = []
    server.fail = null
  })

  // 16
  it('asks the two questions of a folder once, then is ready to write', async () => {
    server.sources = []
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: 'New file' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('Who may read it')).toBeInTheDocument()
    expect(within(dialog).getByText('How sensitive is it')).toBeInTheDocument()
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Payments')
    await user.click(within(dialog).getByRole('button', { name: 'Create' }))
    await user.type(await editor(), '# Severity rules')
    await waitFor(() => expect(sent('POST', '/files')).toHaveLength(1), { timeout: 3000 })
    expect(sent('POST', '/files')[0].body).toMatchObject({
      source_id: 's-new',
      title: 'severity-rules.md',
      text: '# Severity rules',
    })
    expect(await screen.findAllByRole('tab')).toHaveLength(1)
    expect(window.location.search).toMatch(/file=/)
  })

  it('starts a file with one click when a folder exists, also from a template', async () => {
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: 'New file' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.click(await screen.findByRole('button', { name: /Severity rules/ }))
    expect(((await editor()) as HTMLTextAreaElement).value).toMatch(/^# /)
  })

  // 17
  it('keeps typed text while the connection is gone and offers it after a reload', async () => {
    server.files = [
      file('f1', {
        draft: {
          hidden: false,
          mine: true,
          revision: 2,
          title: 'f1.md',
          text: 'old',
          updated_at: NOW,
        },
      }),
    ]
    server.fail = (m) =>
      m === 'PUT' ? new ApiClientError('No connection', 'NETWORK_ERROR', 0) : null
    const first = open('?file=f1')
    fireEvent.change(await editor(), { target: { value: 'old and new' } })
    expect(
      await screen.findByText('Not saved. Kept in this browser.', {}, { timeout: 3000 })
    ).toBeInTheDocument()
    first.unmount()

    server.fail = null
    const user = userEvent.setup()
    open('?file=f1')
    expect(((await editor()) as HTMLTextAreaElement).value).toBe('old')
    await user.click(await screen.findByRole('button', { name: 'Put it back' }))
    await waitFor(
      () =>
        expect(sent('PUT', '/draft').at(-1)?.body).toMatchObject({
          revision: 2,
          text: 'old and new',
        }),
      {
        timeout: 3000,
      }
    )
    await waitFor(() => expect(Object.keys(localStorage)).toHaveLength(0))
  })

  // 22
  it('says that a text with a password is only on this screen', async () => {
    server.files = [
      file('f1', {
        draft: {
          hidden: false,
          mine: true,
          revision: 2,
          title: 'f1.md',
          text: 'old',
          updated_at: NOW,
        },
      }),
    ]
    server.fail = (m) =>
      m === 'PUT' ? new ApiClientError('No connection', 'NETWORK_ERROR', 0) : null
    open('?file=f1')
    fireEvent.change(await editor(), { target: { value: 'password: S3cure-pass!' } })
    expect(
      await screen.findByText('Not saved. The text is only on this screen.', {}, { timeout: 3000 })
    ).toBeInTheDocument()
    expect(Object.keys(localStorage)).toHaveLength(0)
  })

  // 3
  it('names who saved in between and saves over it only when told to', async () => {
    server.files = [
      file('f1', {
        draft: {
          hidden: false,
          mine: true,
          revision: 1,
          title: 'f1.md',
          text: 'old',
          updated_at: NOW,
        },
      }),
    ]
    server.fail = (m, _u, b) =>
      m === 'PUT' && (b as { revision: number }).revision === 1
        ? new ApiClientError('changed', 'AI_KNOWLEDGE_DRAFT_CHANGED', 409, {
            revision: 4,
            saved_by: { id: 'u2', name: 'Lê Hà' },
            saved_at: NOW,
          })
        : null
    const user = userEvent.setup()
    open('?file=f1')
    fireEvent.change(await editor(), { target: { value: 'mine' } })
    expect(
      await screen.findByText(/Lê Hà saved this file/, {}, { timeout: 3000 })
    ).toBeInTheDocument()
    expect(sent('PUT', '/draft')).toHaveLength(1)
    await user.click(screen.getByRole('button', { name: 'Keep mine' }))
    await waitFor(() => expect(sent('PUT', '/draft')).toHaveLength(2))
    expect(sent('PUT', '/draft')[1].body).toMatchObject({ revision: 4, text: 'mine' })
  })

  // 18
  it('gives each added file its own result', async () => {
    const user = userEvent.setup()
    open()
    const input = await waitFor(() => {
      const el = document.querySelector<HTMLInputElement>('input[type="file"]')
      expect(el).not.toBeNull()
      return el!
    })
    fireEvent.change(input, {
      target: {
        files: [
          new File(['# One'], 'one.md'),
          new File(['two'], 'two.txt'),
          new File([new Uint8Array(262145)], 'big.md'),
          new File([new Uint8Array([0x54, 0xea, 0x6e])], 'old.txt'),
          new File(['---'], 'SKILL.md'),
        ],
      },
    })
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Add files' }))
    await waitFor(() => expect(within(dialog).getAllByText('Saved as a draft')).toHaveLength(2))
    expect(within(dialog).getByText('Larger than 256 KB')).toBeInTheDocument()
    expect(within(dialog).getByText('Not UTF-8 text. Save it as UTF-8.')).toBeInTheDocument()
    expect(within(dialog).getByText(/facts an AI looks up/)).toBeInTheDocument()
    await within(dialog).findByRole('button', { name: 'Done' })
    expect(sent('POST', '/files').map((c) => (c.body as { title: string }).title)).toEqual([
      'one.md',
      'two.txt',
    ])
  })

  it('makes a file with a known name a draft of that file, never over an open draft', async () => {
    server.files = [
      file('f1', { title: 'one.md', in_use: version(1) }),
      file('f2', { title: 'two.txt', draft: { hidden: true, mine: false, updated_at: NOW } }),
    ]
    const user = userEvent.setup()
    open()
    await screen.findByText('one.md')
    fireEvent.change(document.querySelector('input[type="file"]')!, {
      target: { files: [new File(['a'], 'one.md'), new File(['b'], 'two.txt')] },
    })
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Add files' }))
    expect(
      await within(dialog).findByText('Saved as a draft of the existing file')
    ).toBeInTheDocument()
    expect(within(dialog).getByText('This file has an open draft already')).toBeInTheDocument()
    expect(sent('PUT', '/files/f1/draft')[0].body).toMatchObject({ revision: 0, text: 'a' })
    await within(dialog).findByRole('button', { name: 'Done' })
    expect(sent('PUT', '/files/f2/draft')).toHaveLength(0)
  })

  // 21
  it('names who works on a closed draft', async () => {
    server.files = [
      file('f1', {
        in_use: version(1),
        draft: {
          hidden: true,
          mine: false,
          updated_at: NOW,
          updated_by: { id: 'u2', name: 'Lê Hà' },
        },
      }),
    ]
    open('?file=f1')
    expect(await screen.findByText('Lê Hà is working on a draft')).toBeInTheDocument()
    expect(await screen.findByText('text in use')).toBeInTheDocument()
    expect(screen.queryByRole('textbox', { name: 'Text' })).toBeNull()
  })

  // 10
  it('shows why a text was rejected beside it', async () => {
    server.files = [
      file('f1', {
        rejected: version(2, {
          status: 'rejected',
          rejected_reason: 'Name the owner.',
          decider: { id: 'u3', name: 'Trần Minh' },
        }),
        versions: [version(2)],
      }),
    ]
    open('?file=f1')
    expect(await screen.findByText('Name the owner.')).toBeInTheDocument()
    expect(screen.getByText(/Trần Minh/)).toBeInTheDocument()
  })

  // 23
  it('approves with the digest that was read, and shows the new text when it changed', async () => {
    server.files = [
      file('f1', {
        waiting: version(2),
        can_approve: true,
        texts: { v2: 'first text', v3: 'second text' },
      } as never),
    ]
    server.fail = (m, u) => {
      if (m !== 'POST' || !u.endsWith('/approve')) return null
      if (sent('POST', '/approve').length > 1) return null
      server.files[0].waiting = version(3)
      return new ApiClientError('changed', 'AI_KNOWLEDGE_TEXT_CHANGED', 409, { version_id: 'v3' })
    }
    const user = userEvent.setup()
    open('?file=f1')
    await screen.findByText('first text')
    await user.click(screen.getByRole('button', { name: 'Approve' }))
    expect(await screen.findByText('The text changed while you were reading')).toBeInTheDocument()
    await screen.findByText('second text')
    await user.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(sent('POST', '/approve')).toHaveLength(2))
    expect(sent('POST', '/approve').map((c) => c.body)).toEqual([
      { version_id: 'v2', digest: 'd-v2', acknowledge_quarantine: false },
      { version_id: 'v3', digest: 'd-v3', acknowledge_quarantine: false },
    ])
  })

  it('sends exactly what is on the screen', async () => {
    server.files = [
      file('f1', {
        draft: {
          hidden: false,
          mine: true,
          revision: 1,
          title: 'f1.md',
          text: 'old',
          updated_at: NOW,
        },
      }),
    ]
    const user = userEvent.setup()
    open('?file=f1')
    fireEvent.change(await editor(), { target: { value: 'last word' } })
    await user.click(screen.getByRole('button', { name: 'Send for approval' }))
    await waitFor(() => expect(sent('POST', '/versions')).toHaveLength(1))
    expect(sent('PUT', '/draft').at(-1)?.body).toMatchObject({ text: 'last word' })
    expect(sent('POST', '/versions')[0].body).toEqual({ revision: 2 })
  })

  // 12
  it('gives a reader the text in use and nothing to change it with', async () => {
    access.manage = false
    server.files = [file('f1', { in_use: version(1) })]
    open('?file=f1')
    expect(await screen.findByText('text in use')).toBeInTheDocument()
    for (const name of ['New file', 'New folder', 'Send for approval', 'Approve'])
      expect(screen.queryByRole('button', { name })).toBeNull()
  })

  // 26
  it('holds 0, a few and 300 files, and 200 versions of one', async () => {
    const versions = Array.from({ length: 200 }, (_, i) =>
      version(200 - i, { status: 'superseded' })
    )
    server.files = Array.from({ length: 300 }, (_, i) =>
      file(`n${i}`, { in_use: version(1), versions })
    )
    const user = userEvent.setup()
    open('?file=n0')
    const tree = await screen.findByRole('navigation', { name: 'Files' })
    await within(tree).findByText('n0.md')
    expect(tree.querySelectorAll('[data-tree-row]').length).toBeLessThan(60)
    await user.click(within(tree).getByRole('button', { name: /Show 50 more, 250 left/ }))
    expect(within(tree).getByRole('button', { name: /200 left/ })).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'History' }))
    // The newest 20 and the version in use, which is the oldest one here.
    expect(await screen.findAllByText(/^Version \d+$/)).toHaveLength(21)
    expect(screen.getByText('Version 1')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Show 20 more, 179 left' }))
    expect(screen.getAllByText(/^Version \d+$/)).toHaveLength(41)
  })

  it('a kept text put back before the editor is there still comes back', async () => {
    const draft = {
      hidden: false,
      mine: true,
      revision: 1,
      title: 'f1.md',
      text: 'saved',
      updated_at: NOW,
    }
    server.files = [file('f1', { draft })]
    keepCopy({ space: 'knowledge', tenant: 't1', person: 'me' }, 'f1', {
      revision: 1,
      title: 'f1.md',
      text: 'typed and not saved',
    })
    late.on = true
    const user = userEvent.setup()
    open('?file=f1')
    await user.click(await screen.findByRole('button', { name: 'Put it back' }))
    act(() => late.show())
    expect(((await editor()) as HTMLTextAreaElement).value).toBe('typed and not saved')
  })

  it('history has its own buttons, finds a version by number and by its writer', async () => {
    const versions = Array.from({ length: 60 }, (_, i) =>
      version(60 - i, i === 40 ? { author: { id: 'u3', name: 'Trần Minh' } } : {})
    )
    server.files = [file('f1', { in_use: versions[0], versions })]
    const user = userEvent.setup()
    open('?file=f1')
    await user.click(await screen.findByRole('button', { name: 'History' }))
    expect(screen.queryByRole('button', { name: 'History' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Try a question' })).toBeNull()

    const number = screen.getByRole('searchbox', { name: 'Go to version' })
    await user.type(number, '99{Enter}')
    expect(screen.getByRole('status')).toHaveTextContent('No version 99')
    await user.clear(number)
    await user.type(number, '7{Enter}')
    expect(screen.getByRole('button', { name: /Version 7/, current: true })).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: /Written by/ }))
    await user.click(await screen.findByRole('menuitemradio', { name: /Trần Minh/ }))
    // Theirs, and nothing else: the version in use is somebody else's.
    expect(screen.getAllByText(/^Version \d+$/).map((e) => e.textContent)).toEqual(['Version 20'])
  })

  it('a phone shows the versions, then the text of one; turning it keeps the place', async () => {
    const heard = new Set<() => void>()
    vi.stubGlobal('matchMedia', () => ({
      matches: false,
      addEventListener: (_: string, f: () => void) => heard.add(f),
      removeEventListener: (_: string, f: () => void) => heard.delete(f),
    }))
    const width = window.innerWidth
    const turn = (w: number) =>
      act(() => {
        window.innerWidth = w
        heard.forEach((f) => f())
      })
    try {
      server.files = [file('f1', { in_use: version(2), versions: [version(2), version(1)] })]
      const user = userEvent.setup()
      open('?file=f1')
      await user.click(await screen.findByRole('button', { name: 'History' }))
      turn(390)
      const old = await screen.findByRole('button', { name: /Version 1/ })
      await user.click(old)
      expect(old).not.toBeVisible()
      expect(await screen.findByRole('region', { name: 'Preview' })).toBeVisible()
      await user.click(screen.getByRole('button', { name: 'All versions' }))
      expect(old).toBeVisible()
      turn(1440)
      expect(screen.getByRole('button', { name: /Version 1/, current: true })).toBeVisible()
    } finally {
      window.innerWidth = width
      vi.unstubAllGlobals()
    }
  })

  it('keeps the text of every open file when another one is shown', async () => {
    server.files = ['f1', 'f2'].map((id) =>
      file(id, {
        draft: {
          hidden: false,
          mine: true,
          revision: 1,
          title: `${id}.md`,
          text: id,
          updated_at: NOW,
        },
      })
    )
    const user = userEvent.setup()
    open('?file=f1')
    fireEvent.change(await editor(), { target: { value: 'typed in f1' } })
    const tree = screen.getByRole('navigation', { name: 'Files' })
    await user.click(within(tree).getByRole('button', { name: /f2\.md/ }))
    await waitFor(async () => expect(((await editor()) as HTMLTextAreaElement).value).toBe('f2'))
    await user.click(screen.getByRole('tab', { name: /f1\.md/ }))
    await act(async () => {})
    expect(((await editor()) as HTMLTextAreaElement).value).toBe('typed in f1')
  })
})
