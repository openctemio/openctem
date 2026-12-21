import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { I18nProvider } from '@/context/i18n-provider'
import {
  OwnerConfirmationSection,
  ownerConfirmationError,
  ownerConfirmationFormFrom,
  ownerConfirmationPayload,
} from '../owner-confirmation-section'

const wrap = (ui: React.ReactNode, locale: 'en' | 'vi' = 'en') =>
  render(<I18nProvider locale={locale}>{ui}</I18nProvider>)

describe('owner confirmation settings', () => {
  it('defaults to on, every 180 days, and sends nothing for the defaults', () => {
    const form = ownerConfirmationFormFrom({})
    expect(form).toEqual({ enabled: true, days: '180' })
    expect(ownerConfirmationPayload(form)).toEqual({})
  })

  it('sends only what differs from the defaults', () => {
    expect(ownerConfirmationPayload({ enabled: false, days: '180' })).toEqual({ disabled: true })
    expect(ownerConfirmationPayload({ enabled: true, days: '90' })).toEqual({ interval_days: 90 })
    expect(ownerConfirmationFormFrom({ disabled: true, interval_days: 60 })).toEqual({
      enabled: false,
      days: '60',
    })
  })

  it('refuses days outside 30 to 730 and fractions', () => {
    for (const days of ['29', '731', '1.5', '', 'abc']) {
      expect(ownerConfirmationError({ enabled: true, days })).toBe(true)
    }
    for (const days of ['30', '180', '730']) {
      expect(ownerConfirmationError({ enabled: true, days })).toBe(false)
    }
  })

  it('shows the switch and the days, and reports changes', () => {
    const onChange = vi.fn()
    wrap(<OwnerConfirmationSection value={{ enabled: true, days: '180' }} onChange={onChange} />)
    expect(screen.getByText('Owner confirmation')).toBeInTheDocument()
    expect(screen.getByText('Ask owners to confirm their key assets')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Every N days'), { target: { value: '90' } })
    expect(onChange).toHaveBeenCalledWith({ enabled: true, days: '90' })
    fireEvent.click(screen.getByRole('switch'))
    expect(onChange).toHaveBeenCalledWith({ enabled: false, days: '180' })
  })

  it('locks the days while the question is off', () => {
    wrap(<OwnerConfirmationSection value={{ enabled: false, days: '180' }} onChange={vi.fn()} />)
    expect(screen.getByLabelText('Every N days')).toBeDisabled()
  })

  it('renders in Vietnamese', () => {
    wrap(
      <OwnerConfirmationSection value={{ enabled: true, days: '180' }} onChange={vi.fn()} />,
      'vi'
    )
    expect(screen.getByText('Xác nhận chủ sở hữu')).toBeInTheDocument()
    expect(screen.getByLabelText('Mỗi N ngày')).toBeInTheDocument()
    expect(screen.queryByText('Every N days')).not.toBeInTheDocument()
  })
})
