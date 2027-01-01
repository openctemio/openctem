import { readFileSync } from 'node:fs'
import { join } from 'node:path'

import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { I18nProvider } from '@/context/i18n-provider'

import type { AIActs } from '../api/ai-acts'

const update = vi.fn()
vi.mock('../api/ai-acts', () => ({ updateAIActs: (u: unknown) => update(u) }))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn() } }))
vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))

import { AIActsForm } from '../components/ai-acts-form'

// jsdom has neither; the open select calls both.
Element.prototype.scrollIntoView ??= () => {}
Element.prototype.hasPointerCapture ??= () => false

const reading = { normal: 'run', ask_all: 'run', read_only: 'run' } as const
const writing = { normal: 'run', ask_all: 'ask', read_only: 'never' } as const
const acts: AIActs = {
  mode: 'normal',
  groups: [
    { group: 'read_findings', reads: true, by_mode: reading, allowed: ['run', 'never'] },
    { group: 'comment', reads: false, by_mode: writing, allowed: ['run', 'ask', 'never'] },
    { group: 'a_new_kind', reads: false, by_mode: writing, allowed: ['ask', 'never'] },
  ],
  limits: [
    { key: 'work', per: 'hour', limit: 0, default: 0, set: false },
    { key: 'outside', per: 'hour', limit: 1000, default: 1000, set: false },
    { key: 'day', per: 'day', limit: 50000, default: 50000, set: false },
  ],
  limit_max: 1_000_000,
}

const show = (a: AIActs = acts, canEdit = true, locale = 'en', triageConfirms = false) =>
  render(
    <I18nProvider locale={locale}>
      <h1 id="page-title">When AI has to ask</h1>
      <AIActsForm acts={a} canEdit={canEdit} triageConfirms={triageConfirms} />
    </I18nProvider>
  )

describe('When AI has to ask', () => {
  beforeEach(() => update.mockReset().mockResolvedValue(acts))

  it('is one choice; the kinds of work stay closed', () => {
    show()
    expect(screen.getByRole('radiogroup', { name: 'When AI has to ask' })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: /Make changes at once/ })).toBeChecked()
    expect(screen.queryByText('Comment')).toBeNull()
    expect(screen.getByText('As chosen above')).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
  })

  it('saves the choice', async () => {
    show()
    fireEvent.click(screen.getByRole('radio', { name: /Read only/ }))
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({ mode: 'read_only', groups: {}, limits: {} })
    )
  })

  it('shows what each kind follows, and counts what is set differently', () => {
    show({ ...acts, groups: acts.groups.map((g, i) => (i === 1 ? { ...g, set: 'ask' } : g)) })
    expect(screen.getByText('1 set differently')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work/ }))
    expect(screen.getByRole('combobox', { name: 'Comment' })).toHaveTextContent('Asks first')
    expect(screen.getByRole('combobox', { name: /Findings/ })).toHaveTextContent('At once')
    // A kind this page has no words for is still there to be set.
    expect(screen.getByRole('combobox', { name: 'a new kind' })).toBeInTheDocument()
  })

  it('allows no change in "Read only", also not one that was set differently', async () => {
    show({ ...acts, groups: acts.groups.map((g, i) => (i === 1 ? { ...g, set: 'run' } : g)) })
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work/ }))
    expect(screen.getByRole('combobox', { name: 'Comment' })).toHaveTextContent('At once')
    fireEvent.click(screen.getByRole('radio', { name: /Read only/ }))
    const comment = screen.getByRole('combobox', { name: 'Comment' })
    expect(comment).toHaveTextContent('Not allowed')
    expect(comment).toBeDisabled()
    expect(screen.getByRole('combobox', { name: /Findings/ })).toBeEnabled()
    // The exception is kept for the day the organization leaves "Read only".
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        mode: 'read_only',
        groups: { comment: 'run' },
        limits: {},
      })
    )
  })

  it.each([
    ['en', 'Change it under Use cases'],
    ['vi', 'Đổi ở Trường hợp sử dụng'],
  ])('names what it does not cover: AI triage that confirms by itself (%s)', (locale, link) => {
    const { unmount } = show(acts, true, locale)
    expect(screen.queryByRole('link', { name: link })).toBeNull()
    unmount()
    show(acts, true, locale, true)
    expect(screen.getByRole('link', { name: link })).toHaveAttribute(
      'href',
      '/settings/ai#ai-use-cases'
    )
  })

  it('cannot be changed by somebody who may only look', () => {
    show(acts, false)
    expect(screen.getByRole('radio', { name: /Read only/ })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work/ }))
    expect(screen.getByRole('combobox', { name: 'Comment' })).toBeDisabled()
  })

  const asks: AIActs = {
    ...acts,
    groups: [
      {
        group: 'fix',
        reads: false,
        by_mode: { normal: 'ask', ask_all: 'ask', read_only: 'never' },
        allowed: ['ask', 'never'],
      },
    ],
  }

  it('offers "Always asks" and "Not allowed" where no setting ends the question', async () => {
    show(asks)
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work/ }))
    const select = screen.getByRole('combobox', { name: 'Report fixes' })
    expect(select).toHaveTextContent('Always asks')
    await userEvent.click(select)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Always asks',
      'Not allowed',
    ])
    await userEvent.click(screen.getByRole('option', { name: 'Not allowed' }))
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({ mode: 'normal', groups: { fix: 'never' }, limits: {} })
    )
  })

  it('has no select where nothing can be chosen', () => {
    show({ ...asks, groups: [{ ...asks.groups[0], allowed: ['ask'] }] })
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work/ }))
    expect(screen.queryByRole('combobox')).toBeNull()
    expect(screen.getByText('Always asks')).toBeInTheDocument()
  })

  it.each(['en', 'vi'])('has words for every kind of work (%s)', (locale) => {
    const go = readFileSync(
      join(process.cwd(), '..', 'server', 'pkg/domain/aiact/aiact.go'),
      'utf8'
    )
    const never = ['decide', 'secrets', 'admin']
    const groups = [...go.matchAll(/^\tGroup\w+\s+Group\s+= "(\w+)"/gm)]
      .map((m) => m[1])
      .filter((g) => !never.includes(g))
    expect(groups.length).toBeGreaterThan(15)
    show(
      {
        ...acts,
        groups: groups.map((group) => ({
          group,
          reads: false,
          by_mode: writing,
          allowed: ['run', 'ask', 'never'],
        })),
      },
      true,
      locale
    )
    fireEvent.click(screen.getByRole('button', { name: /Kinds of work|Từng loại việc/ }))
    for (const g of groups) expect(screen.queryByText(g.replaceAll('_', ' ')), g).toBeNull()
  })

  /** The same settings with one limit the organization chose. */
  const limited = (key: string, limit: number): AIActs => ({
    ...acts,
    limits: acts.limits.map((l) => (l.key === key ? { ...l, limit, set: true } : l)),
  })
  const openLimits = () => fireEvent.click(screen.getByRole('button', { name: /Change limits/ }))
  const choose = async (row: string, option: string) => {
    await userEvent.click(screen.getByRole('combobox', { name: row }))
    await userEvent.click(screen.getByRole('option', { name: option }))
  }
  const saved = (limits: Record<string, number>) =>
    waitFor(() => expect(update).toHaveBeenCalledWith({ mode: 'normal', groups: {}, limits }))

  it('keeps the limits closed and says whether one was set', () => {
    const { unmount } = show()
    expect(screen.getByRole('button', { name: /Change limits.*Defaults/ })).toBeInTheDocument()
    expect(screen.queryByText('Changes to findings')).toBeNull()
    openLimits()
    expect(screen.getByRole('combobox', { name: 'Changes to findings' })).toHaveTextContent(
      'No limit'
    )
    expect(screen.getByRole('combobox', { name: 'Fix reports and re-checks' })).toHaveTextContent(
      '1,000 findings an hour'
    )
    expect(screen.getByRole('combobox', { name: 'All changes in a day' })).toHaveTextContent(
      '50,000 findings a day'
    )
    expect(screen.queryByRole('textbox')).toBeNull()
    unmount()
    show(limited('day', 0))
    expect(screen.getByText('1 set')).toBeInTheDocument()
  })

  it('saves the limit that was chosen, in the same request as the rest', async () => {
    show()
    fireEvent.click(screen.getByRole('radio', { name: /Ask before every change/ }))
    openLimits()
    await choose('Changes to findings', '200 findings an hour')
    await choose('All changes in a day', 'No limit')
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        mode: 'ask_all',
        groups: {},
        limits: { work: 200, day: 0 },
      })
    )
    expect(update).toHaveBeenCalledTimes(1)
  })

  it('leaves out a limit that is the default again', async () => {
    show(limited('outside', 200))
    openLimits()
    await choose('Fix reports and re-checks', '1,000 findings an hour')
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await saved({})
  })

  it('opens "Another number" for a limit that is not in the list', async () => {
    show(limited('day', 120_000))
    openLimits()
    expect(screen.getByRole('combobox', { name: 'All changes in a day' })).toHaveTextContent(
      'Another number'
    )
    const box = screen.getByRole('textbox', { name: 'All changes in a day' })
    expect(box).toHaveValue('120,000')
    expect(screen.queryByRole('region', { name: 'Unsaved changes' })).toBeNull()
    fireEvent.change(box, { target: { value: '30000' } })
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await saved({ day: 30_000 })
  })

  it.each(['0', '-5', '1.5', 'many', '2,000,000', ''])('does not send "%s"', async (text) => {
    show(limited('day', 120_000))
    openLimits()
    fireEvent.change(screen.getByRole('textbox', { name: 'All changes in a day' }), {
      target: { value: text },
    })
    expect(screen.getByText('Enter a number from 1 to 1,000,000')).toBeInTheDocument()
    const save = screen.getByRole('button', { name: /^Save/ })
    expect(save).toBeDisabled()
    fireEvent.click(save)
    fireEvent.keyDown(document.body, { key: 's', ctrlKey: true })
    expect(update).not.toHaveBeenCalled()
  })

  it('locks the limits in "Read only" and keeps what was set', async () => {
    show(limited('work', 200))
    openLimits()
    fireEvent.click(screen.getByRole('radio', { name: /Read only/ }))
    for (const row of ['Changes to findings', 'Fix reports and re-checks', 'All changes in a day'])
      expect(screen.getByRole('combobox', { name: row })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({ mode: 'read_only', groups: {}, limits: { work: 200 } })
    )
  })

  it('switches to "Read only" also with a half-typed number, which is left as it was', async () => {
    show(limited('day', 120_000))
    openLimits()
    fireEvent.change(screen.getByRole('textbox', { name: 'All changes in a day' }), {
      target: { value: '' },
    })
    fireEvent.click(screen.getByRole('radio', { name: /Read only/ }))
    await userEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() =>
      expect(update).toHaveBeenCalledWith({
        mode: 'read_only',
        groups: {},
        limits: { day: 120_000 },
      })
    )
  })

  it('shows the limits to somebody who may only look, and locks them', () => {
    show(limited('day', 120_000), false)
    openLimits()
    expect(screen.getByRole('combobox', { name: 'Changes to findings' })).toBeDisabled()
    expect(screen.getByRole('textbox', { name: 'All changes in a day' })).toBeDisabled()
  })

  it('discards a typed number', () => {
    show(limited('day', 120_000))
    openLimits()
    const box = screen.getByRole('textbox', { name: 'All changes in a day' })
    fireEvent.change(box, { target: { value: 'x' } })
    fireEvent.click(screen.getByRole('button', { name: /Discard/ }))
    expect(screen.getByRole('textbox', { name: 'All changes in a day' })).toHaveValue('120,000')
  })

  it.each(['en', 'vi'])('has words for every limit the server knows (%s)', (locale) => {
    const go = readFileSync(
      join(process.cwd(), '..', 'server', 'pkg/domain/tenant/acts_limits.go'),
      'utf8'
    )
    const keys = [...go.matchAll(/ActsLimit\w+\s+ActsLimit = "(\w+)"/g)].map((m) => m[1])
    expect(keys.sort()).toEqual(['day', 'outside', 'work'])
    show({ ...acts, limits: keys.map((key) => ({ ...acts.limits[0], key })) }, true, locale)
    fireEvent.click(screen.getByRole('button', { name: /Change limits|Giới hạn thay đổi/ }))
    for (const k of keys) expect(screen.queryByText(k), k).toBeNull()
    const words = JSON.parse(
      readFileSync(
        join(process.cwd(), `src/lib/i18n/dictionaries/${locale}/serverText.json`),
        'utf8'
      )
    )
    const notices = readFileSync(
      join(process.cwd(), '../server/internal/infra/http/handler/mcp_act_limits.go'),
      'utf8'
    )
    const codes = [...notices.matchAll(/= noticeLimitCode \+ "(\w+)"/g)].map((m) => m[1])
    expect(codes.sort()).toEqual(['changes', 'day', 'fixes'])
    for (const k of codes)
      for (const part of ['title', 'body'])
        expect(words[`serverText.mcp.limit_reached_${k}.${part}`], `${k} ${part}`).toBeTruthy()
    // Only the notice about fix reports and re-checks names them.
    const named = locale === 'vi' ? 'báo đã sửa và kiểm tra lại' : 'fix reports and re-checks'
    expect(
      codes.filter((k) => words[`serverText.mcp.limit_reached_${k}.title`].includes(named))
    ).toEqual(['fixes'])
  })

  it('speaks Vietnamese', () => {
    show(acts, true, 'vi')
    expect(screen.getByRole('radio', { name: /Thay đổi được làm ngay/ })).toBeChecked()
  })
})
