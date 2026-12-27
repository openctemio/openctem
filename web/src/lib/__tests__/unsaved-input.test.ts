import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { hasUnsavedInput, holdUnsaved, markSaved, watchUnsavedInput } from '../unsaved-input'

const el = <T extends Element>(q: string) => document.querySelector(q) as T

describe('hasUnsavedInput', () => {
  let stop = () => {}
  beforeEach(() => {
    window.history.replaceState(null, '', '/settings/general')
    stop = watchUnsavedInput()
  })
  afterEach(() => {
    stop()
    document.body.innerHTML = ''
  })

  it('counts typed text until it is back to what it was', async () => {
    document.body.innerHTML = '<input id="a" value="Example">'
    expect(hasUnsavedInput()).toBe(false)
    await userEvent.type(el('#a'), ' Corp')
    expect(hasUnsavedInput()).toBe(true)
    await userEvent.clear(el('#a'))
    await userEvent.type(el('#a'), 'Example')
    expect(hasUnsavedInput()).toBe(false)
  })

  it('counts a ticked box, a chosen option and a typed password', async () => {
    document.body.innerHTML = '<input id="c" type="checkbox">'
    await userEvent.click(el('#c'))
    expect(hasUnsavedInput()).toBe(true)
    document.body.innerHTML = '<select id="s"><option>a</option><option>b</option></select>'
    await userEvent.selectOptions(el('#s'), 'b')
    expect(hasUnsavedInput()).toBe(true)
    document.body.innerHTML = '<input id="p" type="password">'
    await userEvent.type(el('#p'), 'x')
    expect(hasUnsavedInput()).toBe(true)
  })

  it('does not count a search box', async () => {
    document.body.innerHTML = '<input id="q" type="search"><input id="k" cmdk-input="">'
    await userEvent.type(el('#q'), 'abc')
    await userEvent.type(el('#k'), 'abc')
    expect(hasUnsavedInput()).toBe(false)
  })

  it('remembers an earlier step while its dialog is open, and forgets a closed one', async () => {
    document.body.innerHTML = '<div role="dialog"><input id="a"></div>'
    await userEvent.type(el('#a'), 'step one')
    el('#a').remove()
    expect(hasUnsavedInput()).toBe(true)
    expect(hasUnsavedInput({ onScreenOnly: true })).toBe(false)
    el('[role=dialog]').remove()
    expect(hasUnsavedInput()).toBe(false)
  })

  it('forgets text of a page that was left', async () => {
    document.body.innerHTML = '<input id="a">'
    await userEvent.type(el('#a'), 'x')
    el('#a').remove()
    expect(hasUnsavedInput()).toBe(true)
    window.history.replaceState(null, '', '/findings')
    expect(hasUnsavedInput()).toBe(false)
  })

  it('counts a form that says itself that it has changes', () => {
    const release = holdUnsaved()
    expect(hasUnsavedInput()).toBe(true)
    release()
    expect(hasUnsavedInput()).toBe(false)
  })

  it('starts again from the text that was saved', async () => {
    document.body.innerHTML = '<input id="a"><input id="b"><input id="p" type="password">'
    await userEvent.type(el('#a'), 'web')
    markSaved(el('#a'), 'web')
    expect(hasUnsavedInput()).toBe(false)
    await userEvent.type(el('#a'), ' servers')
    expect(hasUnsavedInput()).toBe(true)
    markSaved(el('#a'), 'web servers')
    // Another field with the same text was not saved with it.
    await userEvent.type(el('#b'), 'web servers')
    expect(hasUnsavedInput()).toBe(true)
    markSaved(el('#b'), 'web servers')
    await userEvent.type(el('#p'), 'example')
    markSaved(el('#p'), 'example')
    expect(hasUnsavedInput()).toBe(true)
    expect(() => markSaved(null, 'web')).not.toThrow()
  })
})
