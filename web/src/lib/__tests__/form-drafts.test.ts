import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('@/features/auth/actions/local-auth-actions', () => ({
  localLogoutAction: vi.fn(() => Promise.resolve()),
}))

vi.mock('@/lib/sign-out', () => ({
  signOutOrSay: async (_target: string, signedOut?: () => void) => signedOut?.(),
}))

import {
  clearFormDrafts,
  PENTEST_FINDING_DRAFT_KEY,
  PENTEST_TEMPLATE_DRAFT_KEY,
} from '../form-drafts'
import {
  readDraft,
  readLastSeen,
  writeDraft,
  writeLastSeen,
} from '@/features/activity/lib/activity-storage'
import { useAuthStore } from '@/stores/auth-store'

describe('form drafts', () => {
  beforeEach(() => {
    localStorage.clear()
    localStorage.setItem(PENTEST_FINDING_DRAFT_KEY, JSON.stringify({ title: 'SQLi PoC' }))
    localStorage.setItem(PENTEST_TEMPLATE_DRAFT_KEY, JSON.stringify({ name: 'XSS' }))
    localStorage.setItem('unrelated', 'keep')
  })

  it('clearFormDrafts removes every draft and nothing else', () => {
    clearFormDrafts()
    expect(localStorage.getItem(PENTEST_FINDING_DRAFT_KEY)).toBeNull()
    expect(localStorage.getItem(PENTEST_TEMPLATE_DRAFT_KEY)).toBeNull()
    expect(localStorage.getItem('unrelated')).toBe('keep')
  })

  it('ending the session drops the drafts, so the next user is not offered them', () => {
    useAuthStore.getState().clearAuth()
    expect(localStorage.getItem(PENTEST_FINDING_DRAFT_KEY)).toBeNull()
    expect(localStorage.getItem(PENTEST_TEMPLATE_DRAFT_KEY)).toBeNull()
  })
})

describe('comments that were typed and not sent', () => {
  beforeEach(() => {
    localStorage.clear()
    writeDraft('user-1', 'finding:f1', 'half a comment')
    writeDraft('user-1', 'asset:a1', 'another one')
    writeDraft(undefined, 'finding:f2', 'before the user was known')
    writeLastSeen('user-1', 'finding:f1', 1000)
    localStorage.setItem('unrelated', 'keep')
  })

  it.each([
    ['signing out', () => useAuthStore.getState().logout()],
    ['the end of the session', () => useAuthStore.getState().clearAuth()],
  ])('%s removes them, and keeps what was seen last', (_name, end) => {
    end()
    expect(readDraft('user-1', 'finding:f1')).toBe('')
    expect(readDraft('user-1', 'asset:a1')).toBe('')
    expect(readDraft(undefined, 'finding:f2')).toBe('')
    expect(readLastSeen('user-1', 'finding:f1')).toBe(1000)
    expect(localStorage.getItem('unrelated')).toBe('keep')
  })
})
