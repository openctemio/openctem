import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { HandoverBlock } from '../handover-block'

const copy = vi.fn(async (_text: string) => true)
vi.mock('@/lib/clipboard', () => ({ copyToClipboard: (text: string) => copy(text) }))
let phone = false
vi.mock('@/hooks/use-mobile', () => ({ useIsMobile: () => phone }))

const message = 'Hello,\nplease register an app.'

function withShare(share: (data: ShareData) => Promise<void>) {
  const spy = vi.fn(share)
  Object.defineProperty(navigator, 'share', { value: spy, configurable: true })
  Object.defineProperty(navigator, 'canShare', { value: () => true, configurable: true })
  return spy
}

afterEach(() => {
  phone = false
  copy.mockClear()
  Reflect.deleteProperty(navigator, 'share')
  Reflect.deleteProperty(navigator, 'canShare')
})

const click = (name: RegExp) => fireEvent.click(screen.getByRole('button', { name }))

describe('HandoverBlock', () => {
  it('copies on a desktop, even where the browser can share', async () => {
    const share = withShare(async () => {})
    render(<HandoverBlock provider="entra_id" message={message} />)
    expect(screen.queryByRole('button', { name: /share/i })).toBeNull()
    click(/copy instructions to send/i)
    await waitFor(() => expect(copy).toHaveBeenCalledWith(message))
    expect(await screen.findByText('Copied. Paste it into a mail or chat.')).toBeTruthy()
    expect(share).not.toHaveBeenCalled()
  })

  it('opens the share sheet of a phone with the text only', async () => {
    phone = true
    const share = withShare(async () => {})
    render(<HandoverBlock provider="entra_id" message={message} />)
    click(/share instructions/i)
    await waitFor(() => expect(share).toHaveBeenCalledWith({ text: message }))
    expect(copy).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Copy' })).toBeTruthy()
  })

  it('shows nothing when the person cancels the share sheet', async () => {
    phone = true
    const share = withShare(async () => {
      throw new DOMException('cancelled', 'AbortError')
    })
    render(<HandoverBlock provider="entra_id" message={message} />)
    click(/share instructions/i)
    await waitFor(() => expect(share).toHaveBeenCalled())
    expect(copy).not.toHaveBeenCalled()
    expect(screen.queryByText(/copied/i)).toBeNull()
  })

  it('copies when sharing fails', async () => {
    phone = true
    withShare(async () => {
      throw new DOMException('no', 'NotAllowedError')
    })
    render(<HandoverBlock provider="entra_id" message={message} />)
    click(/share instructions/i)
    await waitFor(() => expect(copy).toHaveBeenCalledWith(message))
  })

  it('offers copy on a phone without a share sheet (plain http)', () => {
    phone = true
    render(<HandoverBlock provider="google_workspace" message={message} />)
    expect(screen.queryByRole('button', { name: /share/i })).toBeNull()
    expect(screen.getByRole('button', { name: /copy instructions to send/i })).toBeTruthy()
  })

  it('selects the text to copy by hand when copying fails', async () => {
    copy.mockResolvedValueOnce(false)
    render(<HandoverBlock provider="entra_id" message={message} />)
    click(/copy instructions to send/i)
    expect(await screen.findByText(/please register an app/)).toBeTruthy()
  })

  it('shows the text on "Read it first"', () => {
    render(<HandoverBlock provider="entra_id" message={message} />)
    expect(screen.queryByText(/please register an app/)).toBeNull()
    click(/read it first/i)
    expect(screen.getByText(/please register an app/)).toBeTruthy()
  })
})
