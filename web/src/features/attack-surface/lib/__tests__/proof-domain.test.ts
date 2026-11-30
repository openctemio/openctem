import { describe, expect, it } from 'vitest'
import { proofDomainOf } from '../proof-domain'

describe('proofDomainOf', () => {
  it.each([
    ['example.com', 'example.com'],
    ['  Example.COM  ', 'example.com'],
    ['example.com.', 'example.com'],
    ['*.example.com', 'example.com'],
    ['https://www.example.com/login?x=1', 'www.example.com'],
    ['www.example.com:8443', 'www.example.com'],
    ['shop.example.co.uk', 'shop.example.co.uk'],
    ['xn--bcher-kva.example', 'xn--bcher-kva.example'],
    ['ví-dụ.example.vn', 'ví-dụ.example.vn'],
  ])('reads %s as %s', (text, want) => {
    expect(proofDomainOf(text)).toBe(want)
  })

  it.each([
    '',
    'openctem',
    'example',
    '10.0.0.1',
    '2001:db8::1',
    'user@example.com',
    'two words.com',
    '-bad.example.com',
    'bad-.example.com',
    'example.c0m',
    `${'a'.repeat(64)}.example.com`,
    `${'a.'.repeat(130)}com`,
  ])('refuses %s', (text) => {
    expect(proofDomainOf(text)).toBeNull()
  })
})
