import { describe, expect, it } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'
import type { Asset } from '../../types'
import { assetConflict, editOf, expectedBody } from '../asset-conflict'

const shown = {
  name: 'web-01',
  description: undefined,
  criticality: 'medium',
  scope: 'internal',
  impactIntegrity: undefined,
} as unknown as Asset

describe('an asset edit', () => {
  it('sends only what was changed, with the value it was made on', () => {
    const edit = editOf(shown, {
      name: 'web-01',
      description: '',
      criticality: 'high',
      scope: 'internal',
      impactIntegrity: 'low',
      tagsAdd: ['eu'],
    })
    expect(edit).toEqual({
      criticality: 'high',
      impactIntegrity: 'low',
      tagsAdd: ['eu'],
      expected: { criticality: 'medium', impactIntegrity: '' },
    })
    expect(expectedBody(edit.expected)).toEqual({ criticality: 'medium', impact_integrity: '' })
  })

  it('replaces a value the person was told about', () => {
    const edit = editOf(shown, { criticality: 'high' }, { criticality: 'low' })
    expect(edit.expected).toEqual({ criticality: 'low' })
  })

  it('sends no comparison when no compared field changed', () => {
    expect(editOf(shown, { criticality: 'medium', tagsAdd: ['eu'] })).toEqual({ tagsAdd: ['eu'] })
  })

  it('reads what someone else saved from the refusal', () => {
    const refused = new ApiClientError('changed', 'ASSET_CHANGED', 409, {
      asset_id: 'a',
      current: { criticality: 'low', owner_ref: '' },
    })
    expect(assetConflict(refused)).toEqual({ criticality: 'low', ownerRef: '' })
    expect(assetConflict(new ApiClientError('no', 'CONFLICT', 409))).toBeNull()
  })
})
