import { describe, expect, it, vi, beforeEach } from 'vitest'

const post = vi.hoisted(() => vi.fn())
vi.mock('@/lib/api/client', () => ({ get: vi.fn(), post }))

import {
  CAMPAIGN_TYPES,
  OFFERED_TYPES,
  TAB_STAGES,
  campaignDetailHref,
  campaignListUrl,
  createCampaign,
  kindOfType,
} from '../campaigns-api'

beforeEach(() => post.mockReset())

describe('campaign list query', () => {
  it('asks for the stages of the open tab, the kind, the type and the search', () => {
    const url = new URL(
      campaignListUrl({ tab: 'active', kind: 'fix', types: ['emergency'], search: ' openssl ' }),
      'http://x'
    )
    expect(url.pathname).toBe('/api/v1/campaigns')
    expect(url.searchParams.get('stage')).toBe('work,report,verify,follow_up,on_hold')
    expect(url.searchParams.get('kind')).toBe('fix')
    expect(url.searchParams.get('type')).toBe('emergency')
    expect(url.searchParams.get('search')).toBe('openssl')
    expect(url.searchParams.get('page')).toBe('1')
    expect(url.searchParams.get('per_page')).toBe('25')
  })

  it('leaves out empty filters', () => {
    const url = new URL(
      campaignListUrl({ tab: 'closed', kind: '', types: [], search: '' }),
      'http://x'
    )
    expect(url.searchParams.has('kind')).toBe(false)
    expect(url.searchParams.has('type')).toBe(false)
    expect(url.searchParams.has('search')).toBe(false)
    expect(url.searchParams.get('stage')).toBe('closed,canceled')
  })

  it('puts every stage in exactly one tab', () => {
    const all = Object.values(TAB_STAGES).flat()
    expect(new Set(all).size).toBe(all.length)
    expect([...all].sort()).toEqual(
      ['canceled', 'closed', 'follow_up', 'on_hold', 'plan', 'report', 'verify', 'work'].sort()
    )
  })
})

describe('campaign types', () => {
  it('knows the kind of every type, and none of a foreign key', () => {
    for (const k of ['test', 'fix'] as const)
      for (const type of CAMPAIGN_TYPES[k]) expect(kindOfType(type)).toBe(k)
    expect(kindOfType('purple_team')).toBeUndefined()
  })
})

describe('offered types', () => {
  it('offers only the types that change something, the default first', () => {
    expect(OFFERED_TYPES.test).toEqual(['pentest', 'red_team', 'vuln_assessment', 'cloud_review'])
    expect(OFFERED_TYPES.fix).toEqual(['fix', 'emergency'])
  })

  it('keeps every other key known, for labels and for the list filter', () => {
    for (const k of ['test', 'fix'] as const)
      for (const type of OFFERED_TYPES[k]) expect(CAMPAIGN_TYPES[k]).toContain(type)
    for (const hidden of ['automated', 'third_party', 'due_diligence', 'bug_bounty'])
      expect(CAMPAIGN_TYPES.test).toContain(hidden)
  })
})

describe('campaign links', () => {
  it('opens each kind on its own page, with the id encoded', () => {
    expect(campaignDetailHref('test', 'c1')).toBe('/pentest/campaigns/c1')
    expect(campaignDetailHref('fix', 'c/../x')).toBe('/remediation/campaigns/c%2F..%2Fx')
  })
})

describe('createCampaign', () => {
  it('posts a Test campaign to the pentest route with its end date', async () => {
    post.mockResolvedValue({ id: 'new-1' })
    const id = await createCampaign({
      kind: 'test',
      type: 'red_team',
      name: '  Edge apps  ',
      start: '2027-01-06',
      end: '2027-01-24',
    })
    expect(id).toBe('new-1')
    expect(post).toHaveBeenCalledWith('/api/v1/pentest/campaigns', {
      type: 'red_team',
      name: 'Edge apps',
      start_date: '2027-01-06',
      end_date: '2027-01-24',
    })
  })

  it('sends the targets of a Test campaign so its checklists start', async () => {
    post.mockResolvedValue({ id: 'new-3' })
    await createCampaign({
      kind: 'test',
      type: 'pentest',
      name: 'Shop',
      targets: ['web_app', 'api'],
    })
    expect(post).toHaveBeenCalledWith('/api/v1/pentest/campaigns', {
      type: 'pentest',
      name: 'Shop',
      targets: ['web_app', 'api'],
    })
  })

  it('sends no targets when none are picked, and never to a Fix campaign', async () => {
    post.mockResolvedValue({ id: 'new-4' })
    await createCampaign({ kind: 'test', type: 'pentest', name: 'A', targets: [] })
    expect(post).toHaveBeenLastCalledWith('/api/v1/pentest/campaigns', {
      type: 'pentest',
      name: 'A',
    })
    await createCampaign({ kind: 'fix', type: 'fix', name: 'B', targets: ['web_app'] })
    expect(post).toHaveBeenLastCalledWith('/api/v1/remediation/campaigns/', {
      type: 'fix',
      name: 'B',
    })
  })

  it('posts a Fix campaign to the remediation route with its due date', async () => {
    post.mockResolvedValue({ id: 'new-2' })
    await createCampaign({
      kind: 'fix',
      type: 'emergency',
      name: 'CVE response',
      end: '2027-01-10',
    })
    expect(post).toHaveBeenCalledWith('/api/v1/remediation/campaigns/', {
      type: 'emergency',
      name: 'CVE response',
      due_date: '2027-01-10',
    })
  })
})
