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
    await waitFor(() => expect(update).toHaveBeenCalledWith({ mode: 'read_only', groups: {} }))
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
      expect(update).toHaveBeenCalledWith({ mode: 'read_only', groups: { comment: 'run' } })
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
      expect(update).toHaveBeenCalledWith({ mode: 'normal', groups: { fix: 'never' } })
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

  it('speaks Vietnamese', () => {
    show(acts, true, 'vi')
    expect(screen.getByRole('radio', { name: /Thay đổi được làm ngay/ })).toBeChecked()
  })
})
