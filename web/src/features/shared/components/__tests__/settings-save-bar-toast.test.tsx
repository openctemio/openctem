import { afterEach, describe, expect, it, vi } from 'vitest'
import { render } from '@testing-library/react'
import { SettingsSaveBar } from '../settings-save-bar'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }) }))

const inset = () => document.documentElement.style.getPropertyValue('--toast-bottom-inset')
const bar = (dirty: boolean) => <SettingsSaveBar dirty={dirty} onDiscard={() => {}} />
const barTop = (top: number) =>
  vi
    .spyOn(Element.prototype, 'getBoundingClientRect')
    .mockImplementation(() => ({ top }) as DOMRect)

afterEach(() => vi.restoreAllMocks())

describe('SettingsSaveBar and toasts', () => {
  it('keeps the room of the pinned bar free of toasts, and gives it back', () => {
    barTop(window.innerHeight - 58)
    const { rerender } = render(bar(true))
    expect(inset()).toBe('58px')
    rerender(bar(false))
    expect(inset()).toBe('')
  })

  it('follows the bar while the page scrolls', () => {
    const top = barTop(window.innerHeight - 58)
    render(bar(true))
    // Scrolled to the end: the bar stands at its place in the page.
    top.mockImplementation(() => ({ top: 200 }) as DOMRect)
    window.dispatchEvent(new Event('scroll'))
    expect(inset()).toBe('')
  })

  it('keeps the room while another form still has its bar', () => {
    barTop(window.innerHeight - 58)
    const one = render(bar(true))
    render(bar(true))
    one.unmount()
    expect(inset()).toBe('58px')
  })
})
