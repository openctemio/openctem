import { describe, expect, it } from 'vitest'
import type { KnowledgeFile, KnowledgeVersion } from '../../api/use-ai-knowledge'
import { fileState } from '../file-state'

const v = (over: Partial<KnowledgeVersion> = {}) =>
  ({ id: 'v', version: 1, title: 'a', quarantined: false, ...over }) as KnowledgeVersion
const f = (over: Partial<KnowledgeFile>) =>
  ({ id: 'f', source_id: 's', title: 'a', can_approve: false, ...over }) as KnowledgeFile
const draft = { hidden: false, mine: true, updated_at: '' }

describe('the state of a file in one word', () => {
  it.each([
    ['draft', f({ draft, in_use: v() })],
    ['waiting', f({ waiting: v(), in_use: v() })],
    ['waiting', f({ waiting: v(), draft: { ...draft, hidden: true } })],
    ['heldBack', f({ waiting: v({ quarantined: true }) })],
    ['rejected', f({ rejected: v(), in_use: v() })],
    ['inUse', f({ in_use: v() })],
    ['draft', f({ draft: { ...draft, hidden: true } })],
  ])('%s', (want, file) => expect(fileState(file)).toBe(want))
})
