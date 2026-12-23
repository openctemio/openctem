import { describe, expect, it } from 'vitest'

import { branchRef, runRef } from '../run-ref'

describe('runRef', () => {
  it('names a tag without its ref prefix', () => {
    expect(runRef({ branch: '', ref: 'refs/tags/v1.2.0' })).toEqual({ kind: 'tag', name: 'v1.2.0' })
  })
  it('names a branch and a pull request as before', () => {
    expect(runRef({ branch: 'main', ref: 'refs/heads/main' })).toEqual({
      kind: 'branch',
      name: 'main',
    })
    expect(runRef({ branch: 'pull/7', ref: 'refs/pull/7/merge', pull_request: '7' })).toEqual({
      kind: 'pull_request',
      name: 'pull/7',
    })
  })
  it('reads the scope of a stored tag', () => {
    expect(branchRef('tag:v1.2.0')).toEqual({ kind: 'tag', name: 'v1.2.0' })
    expect(branchRef('v1.2.0')).toEqual({ kind: 'branch', name: 'v1.2.0' })
  })
})
