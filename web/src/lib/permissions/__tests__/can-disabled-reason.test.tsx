/**
 * A control disabled for a missing permission says the sentence the API's 403
 * carries: one name per permission before the click and after it (not
 * "Edit Automations" on the button and "Change automations" in the toast).
 */
import { describe, expect, it } from 'vitest'

import { describePermissionDenied } from '@/lib/api/permission-denied'
import { getDictionary, translate } from '@/lib/i18n'
import { missingPermissionReason } from '../can'

const en = getDictionary('en')
const t = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate(en, key, fallback, vars)

describe('missingPermissionReason', () => {
  it('is the refusal sentence of the same permission', () => {
    const reason = missingPermissionReason('automations:write', false, [], t)
    expect(reason).toBe(describePermissionDenied({ missing_permissions: ['automations:write'] }, t))
    expect(reason).toContain('You need the permission')
    expect(reason).not.toContain('Required permission')
    expect(reason).not.toContain('automations:write')
  })

  it('names only the permissions still missing when all are needed', () => {
    const reason = missingPermissionReason(
      ['findings:assign', 'findings:bulk_update'],
      true,
      ['findings:assign'],
      t
    )
    expect(reason).toBe(
      describePermissionDenied({ missing_permissions: ['findings:bulk_update'] }, t)
    )
  })

  it('lists the choices when any one is enough', () => {
    const reason = missingPermissionReason(['assets:write', 'assets:delete'], false, [], t)
    expect(reason).toBe(describePermissionDenied({ any_of: ['assets:write', 'assets:delete'] }, t))
  })

  it('falls back to the plain refusal when no permission is named', () => {
    expect(missingPermissionReason(undefined, false, [], t)).toBe(
      'You do not have permission to do this.'
    )
  })
})
