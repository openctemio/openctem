/**
 * Vietnamese has no plural forms, so most Vietnamese strings keep one
 * `other` branch. A sentence that speaks of the counted things as a group
 * still needs its own wording for one: "Mỗi phát hiện trong 1 phát hiện còn
 * mở" (each finding of the 1 open finding) and "xác minh chúng" (verify
 * them) were shown for a single finding (UX-374).
 *
 * A Vietnamese plural block whose text says "chúng" (them) or "mỗi ... trong
 * #" (each of the #) about what it counts must carry a branch for one
 * (`=1` or `one`).
 */
import { describe, expect, it } from 'vitest'
import { pluralBlocks, translate } from '@/lib/i18n'
import { vi as viDict } from '../dictionaries/vi'

/** "chúng" as "them"; "chúng tôi"/"chúng ta" are "we". */
const THEM = /chúng(?!\s+(?:tôi|ta)\b)/i
const EACH_OF = /mỗi\s[^.#{]*\strong\s+#/i

describe('Vietnamese sentences about one thing', () => {
  it('a block that says "them" or "each of the #" has a branch for one', () => {
    const missing: string[] = []
    for (const [key, text] of Object.entries(viDict as Record<string, string>)) {
      for (const block of pluralBlocks(text)) {
        const other = block.branches.get('other') ?? ''
        if (!THEM.test(other) && !EACH_OF.test(other)) continue
        if (!block.branches.has('=1') && !block.branches.has('one')) missing.push(key)
      }
    }
    expect(missing).toEqual([])
  })

  it('Mark fixed speaks of one finding as one finding', () => {
    const say = (key: string, vars: Record<string, number>) =>
      translate(viDict, key, undefined, vars, 'vi')
    const one = say('remediationHub.markFixed.description', { n: 1 })
    expect(one).not.toMatch(/trong 1 phát hiện/)
    expect(one).toMatch(/^Phát hiện còn mở được báo sửa và kiểm tra lại\./)
    expect(say('remediationHub.markFixed.description', { n: 3 })).toMatch(
      /^Mỗi phát hiện trong 3 phát hiện còn mở/
    )
    const review = say('remediationHub.markFixed.nextReview', { count: 1 })
    expect(review).not.toMatch(/chúng/)
    expect(say('remediationHub.markFixed.nextReview', { count: 2 })).toMatch(/chúng/)
  })
})
