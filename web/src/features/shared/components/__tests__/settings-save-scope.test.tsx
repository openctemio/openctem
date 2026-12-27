/**
 * One bar for every section of a page (server/docs/specs/settings-one-save-bar.md).
 */
import { useState } from 'react'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { useSaveQuestion } from '../../lib/use-save-question'
import { SettingsSaveBar } from '../settings-save-bar'
import { SettingsSaveScope } from '../settings-save-scope'

const push = vi.fn()
vi.mock('next/navigation', () => ({ useRouter: () => ({ push }) }))

/** A section with one text field, saved by `put`, as the AI settings cards are. */
function Section({
  name,
  put,
  valid = () => true,
  ask,
  changes,
}: {
  name: string
  put: (value: string) => Promise<void>
  valid?: (value: string) => boolean
  /** Saving asks first, as a change that loosens protection does. */
  ask?: boolean
  changes?: string[]
}) {
  const [saved, setSaved] = useState('')
  const [draft, setDraft] = useState('')
  const [saving, setSaving] = useState(false)
  const question = useSaveQuestion()
  const save = async () => {
    setSaving(true)
    try {
      await put(draft)
      setSaved(draft)
      return true
    } catch {
      // The section says what went wrong and keeps the draft.
      return false
    } finally {
      setSaving(false)
    }
  }
  return (
    <section>
      <input
        aria-label={name}
        value={draft}
        aria-invalid={!valid(draft)}
        onChange={(e) => setDraft(e.target.value)}
      />
      {question.dialog.open && (
        <>
          <button onClick={() => void question.dialog.handleConfirm()}>Yes, {name}</button>
          <button onClick={() => question.dialog.onOpenChange(false)}>No, {name}</button>
        </>
      )}
      <SettingsSaveBar
        label={name}
        changes={changes}
        dirty={draft !== saved}
        saving={saving}
        saveDisabled={!valid(draft)}
        onSave={() => (ask ? question.ask(save) : save())}
        onDiscard={() => setDraft(saved)}
      />
    </section>
  )
}

const type = (name: string, value: string) =>
  fireEvent.change(screen.getByLabelText(name), { target: { value } })
const bars = () => screen.queryAllByRole('region', { name: 'Unsaved changes' })
const saveAll = () => userEvent.click(screen.getByRole('button', { name: /save changes/i }))

describe('SettingsSaveScope', () => {
  beforeEach(() => push.mockReset())

  it('shows one bar for two changed sections and names them', async () => {
    render(
      <SettingsSaveScope>
        <Section name="Use cases" put={vi.fn()} />
        <Section name="Limits" put={vi.fn()} />
      </SettingsSaveScope>
    )
    expect(bars()).toHaveLength(0)
    type('Use cases', 'a')
    type('Limits', 'b')
    expect(bars()).toHaveLength(1)
    await userEvent.click(within(bars()[0]!).getByRole('button', { name: 'What changes' }))
    expect(screen.getAllByRole('listitem').map((l) => l.textContent)).toEqual([
      'Use cases',
      'Limits',
    ])
  })

  it('counts the changes when every changed section names its own', () => {
    render(
      <SettingsSaveScope>
        <Section name="A" changes={['Name', 'Time zone']} put={vi.fn()} />
        <Section name="B" changes={['Per hour']} put={vi.fn()} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    expect(screen.getByText('2 unsaved changes')).toBeInTheDocument()
    type('B', 'b')
    expect(screen.getByText('3 unsaved changes')).toBeInTheDocument()
  })

  it('saves the changed sections one after another, and only those', async () => {
    let done = () => {}
    const a = vi.fn(() => new Promise<void>((ok) => (done = ok)))
    const b = vi.fn().mockResolvedValue(undefined)
    const c = vi.fn().mockResolvedValue(undefined)
    render(
      <SettingsSaveScope>
        <Section name="A" put={a} />
        <Section name="B" put={b} />
        <Section name="C" put={c} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    type('C', 'c')
    await saveAll()
    expect(a).toHaveBeenCalledWith('a')
    expect(c).not.toHaveBeenCalled()
    await act(async () => done())
    await waitFor(() => expect(c).toHaveBeenCalledWith('c'))
    await waitFor(() => expect(bars()).toHaveLength(0))
    expect(b).not.toHaveBeenCalled()
  })

  it('stops at a section that fails and keeps every text', async () => {
    const b = vi.fn().mockResolvedValue(undefined)
    render(
      <SettingsSaveScope>
        <Section name="A" put={vi.fn().mockRejectedValue(new Error('no'))} />
        <Section name="B" put={b} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    type('B', 'b')
    await saveAll()
    await waitFor(() => expect(screen.getByRole('button', { name: /save changes/i })).toBeEnabled())
    expect(b).not.toHaveBeenCalled()
    expect(screen.getByLabelText('A')).toHaveValue('a')
    expect(screen.getByLabelText('B')).toHaveValue('b')
    // Taking the failed text back by hand saves nothing by itself.
    type('A', '')
    expect(b).not.toHaveBeenCalled()
  })

  it('waits as long as a save takes, also when its values show later', async () => {
    let stored = (_: boolean) => {}
    function Slow() {
      const [draft, setDraft] = useState('')
      return (
        <>
          <input aria-label="Slow" value={draft} onChange={(e) => setDraft(e.target.value)} />
          <SettingsSaveBar
            label="Slow"
            // Never clean by itself: only the answer counts.
            dirty={draft !== ''}
            onSave={() => new Promise<boolean>((done) => (stored = done))}
            onDiscard={() => setDraft('')}
          />
        </>
      )
    }
    const b = vi.fn().mockResolvedValue(undefined)
    render(
      <SettingsSaveScope>
        <Slow />
        <Section name="B" put={b} />
      </SettingsSaveScope>
    )
    type('Slow', 'a')
    type('B', 'b')
    await saveAll()
    await act(() => new Promise((done) => setTimeout(done, 200)))
    expect(b).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: /save changes/i })).toBeDisabled()
    await act(async () => stored(true))
    await waitFor(() => expect(b).toHaveBeenCalledWith('b'))
  })

  it('waits for the question of a section, and a No saves nothing', async () => {
    const a = vi.fn().mockResolvedValue(undefined)
    const b = vi.fn().mockResolvedValue(undefined)
    render(
      <SettingsSaveScope>
        <Section name="A" ask put={a} />
        <Section name="B" put={b} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    type('B', 'b')
    await saveAll()
    await userEvent.click(screen.getByRole('button', { name: 'No, A' }))
    type('A', '')
    expect(b).not.toHaveBeenCalled()
    type('A', 'a')
    await saveAll()
    await userEvent.click(screen.getByRole('button', { name: 'Yes, A' }))
    await waitFor(() => expect(b).toHaveBeenCalledWith('b'))
    expect(a).toHaveBeenCalledTimes(1)
  })

  it('saves nothing while one value is wrong and goes to it', async () => {
    const a = vi.fn().mockResolvedValue(undefined)
    render(
      <SettingsSaveScope>
        <Section name="A" put={a} />
        <Section name="B" valid={(v) => v !== 'bad'} put={vi.fn()} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    type('B', 'bad')
    await saveAll()
    expect(a).not.toHaveBeenCalled()
    await waitFor(() => expect(screen.getByLabelText('B')).toHaveFocus())
  })

  it('discards every section, and leaving asks once', async () => {
    render(
      <SettingsSaveScope>
        <a href="/settings/members">Members</a>
        <Section name="A" put={vi.fn()} />
        <Section name="B" put={vi.fn()} />
      </SettingsSaveScope>
    )
    type('A', 'a')
    type('B', 'b')
    fireEvent.click(screen.getByText('Members'))
    expect(screen.getAllByText('Leave without saving?')).toHaveLength(1)
    await userEvent.click(screen.getByRole('button', { name: 'Stay on this page' }))
    await userEvent.click(screen.getByRole('button', { name: 'Discard' }))
    expect(screen.getByLabelText('A')).toHaveValue('')
    expect(screen.getByLabelText('B')).toHaveValue('')
    expect(bars()).toHaveLength(0)
  })

  function Tabbed({ b = vi.fn() }: { b?: (v: string) => Promise<void> }) {
    const [tab, setTab] = useState('one')
    return (
      <SettingsSaveScope>
        <Tabs value={tab} onValueChange={setTab}>
          <TabsList>
            <TabsTrigger value="one">One</TabsTrigger>
            <TabsTrigger value="two">Two</TabsTrigger>
          </TabsList>
          <TabsContent keep value="one">
            <Section name="A" valid={(v) => v !== 'bad'} put={vi.fn()} />
          </TabsContent>
          <TabsContent keep value="two">
            <Section name="B" put={b} />
          </TabsContent>
        </Tabs>
      </SettingsSaveScope>
    )
  }

  it('keeps the text of a tab when another tab is opened, with the bar on both', async () => {
    render(<Tabbed />)
    // A tab that was never opened is not mounted: it reads nothing.
    expect(screen.queryByLabelText('B')).toBeNull()
    type('A', 'a')
    await userEvent.click(screen.getByRole('tab', { name: 'Two' }))
    expect(screen.getByLabelText('A')).not.toBeVisible()
    expect(bars()).toHaveLength(1)
    type('B', 'b')
    await userEvent.click(screen.getByRole('tab', { name: 'One' }))
    expect(screen.getByLabelText('A')).toHaveValue('a')
    expect(screen.getByLabelText('B')).toHaveValue('b')
  })

  it('opens the tab of a wrong value', async () => {
    render(<Tabbed />)
    type('A', 'bad')
    await userEvent.click(screen.getByRole('tab', { name: 'Two' }))
    await saveAll()
    await waitFor(() => expect(screen.getByLabelText('A')).toBeVisible())
    expect(screen.getByLabelText('A')).toHaveFocus()
  })
})
