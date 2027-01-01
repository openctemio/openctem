import { describe, expect, it } from 'vitest'
import { findingsPageRequest } from '../page-request'

describe('findingsPageRequest with informational', () => {
  it('asks for informational findings only when the link says so', () => {
    expect(
      findingsPageRequest(new URLSearchParams('informational=only'), false).informational
    ).toBe(true)
  })
})
