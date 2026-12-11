/**
 * A one-time secret dialog (here the invitation link, the same hook guards the
 * API key and the sensor token) never closes by accident before the secret was
 * copied: Escape and Done ask first, a copied secret closes at once.
 */
import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import { OneTimeLinkDialog } from '../one-time-link-dialog'

vi.mock('@/lib/clipboard', () => ({ copyToClipboard: vi.fn(async () => true) }))

function setup() {
  const onOpenChange = vi.fn()
  render(
    <I18nProvider locale="en">
      <OneTimeLinkDialog
        open
        onOpenChange={onOpenChange}
        title="Invitation created"
        description="d"
        link="https://example.com/invite/abc"
      />
    </I18nProvider>
  )
  return onOpenChange
}

describe('OneTimeLinkDialog close guard', () => {
  it('asks before closing a link that was not copied', () => {
    const onOpenChange = setup()
    fireEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(onOpenChange).not.toHaveBeenCalled()
    expect(screen.getByText('Close without copying the link?')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Close anyway' }))
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('closes at once after the link was copied', async () => {
    const onOpenChange = setup()
    fireEvent.click(screen.getByRole('button', { name: 'Copy link' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Copy link' })).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'Done' }))
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false))
    expect(screen.queryByText('Close without copying the link?')).toBeNull()
  })
})
