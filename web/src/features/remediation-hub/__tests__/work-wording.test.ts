/**
 * One person, one name: whoever does a piece of work is its assignee ("Người
 * xử lý"); "owner" belongs to assets. One thing, one name: "công việc".
 */
import { describe, expect, it } from 'vitest'
import hub from '@/lib/i18n/dictionaries/vi/remediationHub.json'
import campaigns from '@/lib/i18n/dictionaries/vi/campaigns.json'

// Keys of remediationHub that speak about who owns an asset.
const ABOUT_ASSETS = new Set([
  'remediationHub.explain.algorithm',
  'remediationHub.owner.assetOwner',
  'remediationHub.ownerAccept.action',
  'remediationHub.ownerAccept.hint',
  'remediationHub.suggestions.keysOwner',
])

describe('work wording', () => {
  it('names the person of a piece of work "Người xử lý"', () => {
    const wrong = Object.entries({ ...hub, ...campaigns })
      .filter(([key]) => !ABOUT_ASSETS.has(key))
      .filter(([, value]) => /người phụ trách|chủ sở hữu/i.test(value))
      .map(([key]) => key)
    expect(wrong).toEqual([])
  })

  it('calls remediation work "công việc", never "tác vụ"', () => {
    const wrong = Object.entries(hub)
      .filter(([, value]) => /tác vụ/i.test(value))
      .map(([key]) => key)
    expect(wrong).toEqual([])
  })
})
