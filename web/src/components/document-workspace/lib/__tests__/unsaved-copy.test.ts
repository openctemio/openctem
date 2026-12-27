import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { clearFormDrafts } from '@/lib/form-drafts'
import { dropCopy, keepCopy, looksLikeCredential, readCopy, type CopyOwner } from '../unsaved-copy'

const me: CopyOwner = { space: 'notes', tenant: 't1', person: 'p1' }
const doc = { revision: 3, title: 'a.md', text: 'plain words' }

describe('the browser copy of unsaved text', () => {
  beforeEach(() => {
    localStorage.clear()
    vi.useFakeTimers({ now: new Date('2026-12-01T10:00:00Z') })
  })
  afterEach(() => vi.useRealTimers())

  it('belongs to one person in one organization', () => {
    expect(keepCopy(me, 'f1', doc)).toBe(true)
    expect(readCopy(me, 'f1')).toMatchObject(doc)
    expect(readCopy({ ...me, person: 'p2' }, 'f1')).toBeNull()
    expect(readCopy({ ...me, tenant: 't2' }, 'f1')).toBeNull()
    expect(keepCopy({ ...me, person: '' }, 'f2', doc)).toBe(false)
  })

  it('goes after saving, at sign-out or a change of organization, and after 7 days', () => {
    keepCopy(me, 'f1', doc)
    dropCopy(me, 'f1')
    expect(readCopy(me, 'f1')).toBeNull()
    keepCopy(me, 'f1', doc)
    clearFormDrafts()
    expect(localStorage.length).toBe(0)
    keepCopy(me, 'f1', doc)
    vi.setSystemTime(new Date('2026-12-08T10:00:01Z'))
    expect(readCopy(me, 'f1')).toBeNull()
    expect(localStorage.length).toBe(0)
  })

  it('takes away what other people left more than 7 days ago', () => {
    keepCopy({ ...me, person: 'gone' }, 'f9', doc)
    vi.setSystemTime(new Date('2026-12-09T10:00:00Z'))
    keepCopy(me, 'f1', doc)
    expect(localStorage.length).toBe(1)
  })

  // Scenario 22.
  it('keeps no text that seems to hold a credential, and drops the older copy', () => {
    keepCopy(me, 'f1', doc)
    expect(keepCopy(me, 'f1', { ...doc, text: 'login\npassword: S3cure-pass!\n' })).toBe(false)
    expect(localStorage.length).toBe(0)
  })

  it.each([
    ['aws', 'key AKIAIOSFODNN7EXAMPLE'],
    ['private key', '-----BEGIN RSA PRIVATE KEY-----'],
    ['assignment', 'api_key = "abcd1234efgh"'],
    ['Vietnamese', 'mật khẩu: Abc@12345'],
    ['address', 'postgres://app:hunter22@db.example.com/x'],
    ['bearer', 'Authorization: Bearer abcdefghijklmnop'],
    ['github', `ghp_${'a1B2'.repeat(9)}`],
    ['long random word', 'x9K2mP7qR4tV8wZ1nB6cD3fG5hJ0kL2s'],
  ])('sees a credential: %s', (_n, text) => expect(looksLikeCredential(text)).toBe(true))

  it.each([
    '# Password rules\n\nPasswords are rotated every 90 days.',
    'https://example.com/a/very/long/path/that/is/not/a/secret/at/all',
    'The token expires after one hour.',
  ])('does not see one in %s', (text) => expect(looksLikeCredential(text)).toBe(false))
})
