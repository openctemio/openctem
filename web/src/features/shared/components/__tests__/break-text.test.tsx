/**
 * Names and addresses break only at separators (K1): the helper inserts
 * <wbr> break opportunities and keeps the text unchanged.
 */
import { describe, it, expect } from 'vitest'
import { render } from '@testing-library/react'
import { BreakText, breakLongWords } from '../break-text'
import { keepIdsWhole } from '../keep-ids-whole'

function html(text: string) {
  const { container } = render(
    <span>
      <BreakText>{text}</BreakText>
    </span>
  )
  return container.firstElementChild as HTMLElement
}

describe('BreakText', () => {
  it('adds a break opportunity after each separator of a host name', () => {
    const el = html('payments-api.example.com')
    expect(el.textContent).toBe('payments-api.example.com')
    expect(el.innerHTML).toBe('payments-<wbr>api.<wbr>example.<wbr>com')
  })

  it('breaks an e-mail address only before the @: each part stays whole', () => {
    const el = html('thong.tin@example.com.vn')
    expect(el.textContent).toBe('thong.tin@example.com.vn')
    expect(el.innerHTML).toBe(
      '<span data-email-part="">thong.tin</span><wbr><span data-email-part="">@example.com.vn</span>'
    )
  })

  it('treats a text with an @ but no address shape as a name', () => {
    const el = html('team@ops/eu')
    expect(el.textContent).toBe('team@ops/eu')
    expect(el.innerHTML).toBe('team<wbr>@ops/<wbr>eu')
  })

  it('leaves plain words alone', () => {
    const el = html('Payments platform external perimeter')
    expect(el.innerHTML).toBe('Payments platform external perimeter')
  })

  it('renders nothing for an empty value', () => {
    expect(html('').innerHTML).toBe('')
  })

  it('wraps a mono token at its separators, not at a letter', () => {
    const el = html('OPENCTEM_HTTPSEC_ALLOW_PRIVATE_CIDRS')
    expect(el.innerHTML).toBe('OPENCTEM_<wbr>HTTPSEC_<wbr>ALLOW_<wbr>PRIVATE_<wbr>CIDRS')
    expect(html('http://localhost:13000/auth/callback/google').innerHTML).toBe(
      'http:<wbr>/<wbr>/<wbr>localhost:<wbr>13000/<wbr>auth/<wbr>callback/<wbr>google'
    )
  })
})

describe('breakLongWords (titles)', () => {
  function title(text: string) {
    const { container } = render(<h2>{keepIdsWhole(text, breakLongWords)}</h2>)
    return container.firstElementChild as HTMLElement
  }

  it('gives a URL title break opportunities at its separators', () => {
    const el = title('https://app29.example.com')
    expect(el.textContent).toBe('https://app29.example.com')
    expect(el.innerHTML).toBe('https:<wbr>/<wbr>/<wbr>app29.<wbr>example.<wbr>com')
  })

  it('leaves short words of a sentence alone and keeps ids whole', () => {
    const el = title('Upgrade lodash to 4.17.21 for CVE-2021-23337')
    expect(el.textContent).toBe('Upgrade lodash to 4.17.21 for CVE-2021-23337')
    expect(el.querySelectorAll('wbr')).toHaveLength(0)
    expect(el.querySelector('[data-slot="id-token"]')?.textContent).toBe('CVE-2021-23337')
  })

  it('breaks only the long word inside a sentence', () => {
    const el = title('Login page on payments-api.internal.example.com')
    expect(el.textContent).toBe('Login page on payments-api.internal.example.com')
    expect(el.innerHTML).toBe('Login page on payments-<wbr>api.<wbr>internal.<wbr>example.<wbr>com')
  })
})
