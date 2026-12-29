import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { I18nProvider } from '@/context/i18n-provider'

import { AuthenticatorSetup, authenticatorEntryName } from '../authenticator-setup'

const URI = 'otpauth://totp/OpenCTEM:ana@example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenCTEM'

describe('AuthenticatorSetup', () => {
  it('shows the QR code, the key, and on a touch screen a link to the app', () => {
    render(<AuthenticatorSetup uri={URI} secret="JBSWY3DPEHPK3PXP" />)
    expect(screen.getByRole('img', { name: /qr code/i })).toBeInTheDocument()
    expect(screen.getByText('JBSW Y3DP EHPK 3PXP')).toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'Open in authenticator app' })
    expect(link).toHaveAttribute('href', URI)
    // Hidden where a mouse points: a phone scans the screen there.
    expect(link).toHaveClass('hidden', 'pointer-coarse:inline-flex')
  })

  it('links only to an authenticator address', () => {
    render(<AuthenticatorSetup uri="https://example.com/" secret="JBSWY3DPEHPK3PXP" />)
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('names the link in Vietnamese', () => {
    render(
      <I18nProvider locale="vi">
        <AuthenticatorSetup uri={URI} secret="JBSWY3DPEHPK3PXP" />
      </I18nProvider>
    )
    expect(screen.getByRole('link', { name: 'Mở trong ứng dụng xác thực' })).toBeInTheDocument()
  })
})

describe('authenticatorEntryName', () => {
  it.each([
    [URI, 'OpenCTEM: ana@example.com'],
    [
      'otpauth://totp/OpenCTEM%20%28ctem.example.com%29:ana%40example.com?secret=A',
      'OpenCTEM (ctem.example.com): ana@example.com',
    ],
    ['otpauth://totp/%E0%A4%A?secret=A', undefined],
    ['otpauth://totp/?secret=A', undefined],
    ['https://example.com/', undefined],
  ])('%s', (uri, name) => expect(authenticatorEntryName(uri)).toBe(name))
})
