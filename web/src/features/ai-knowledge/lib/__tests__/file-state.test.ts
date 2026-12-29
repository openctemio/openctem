import { describe, expect, it } from 'vitest'
import type { KnowledgeFile, KnowledgeVersion } from '../../api/use-ai-knowledge'
import { fileState, readersNote, restrictedNote } from '../file-state'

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

describe('who reads a folder', () => {
  const t = ((_key: string, fallback: string, values?: { count?: number }) =>
    fallback.startsWith('{count') ? `${values?.count} teams` : fallback) as Parameters<
    typeof readersNote
  >[0]
  it.each([
    ['Everyone', { visibility: 'organization', data_class: 'internal', team_ids: [] }],
    // A sensitive folder open to everybody is not: the server gives it to its managers only.
    [
      'Who manages knowledge',
      { visibility: 'organization', data_class: 'restricted', team_ids: [] },
    ],
    ['2 teams', { visibility: 'teams', data_class: 'restricted', team_ids: ['a', 'b'] }],
    ['Only some teams', { visibility: 'teams', data_class: 'internal', team_ids: [] }],
  ] as const)('%s', (want, s) =>
    expect(readersNote(t, { ...s, team_ids: [...s.team_ids] })).toBe(want)
  )

  it('says of both kinds of sensitive folder where its text can go', () => {
    for (const v of ['organization', 'teams'] as const)
      expect(restrictedNote(t, v)).toContain('everybody who may read the finding')
  })
})
