import { describe, expect, it } from 'vitest'
import { authorizedByText, connectionHref, coversText } from '../scope-entry'

describe('authorizedByText', () => {
  it('names every CI/CD connection that manages an entry', () => {
    expect(
      authorizedByText({ origin: 'ci_trust', managed_by: [{ trust_name: 'example-ci' }] })
    ).toBe('CI/CD connection example-ci')
    expect(
      authorizedByText({
        origin: 'ci_trust',
        managed_by: [{ trust_name: 'example-ci' }, { trust_name: 'second' }],
      })
    ).toBe('CI/CD connections example-ci, second')
  })
  it('says what authorizes each source', () => {
    expect(authorizedByText({ authorization_source: 'program' })).toBe('A bug bounty program')
    expect(authorizedByText({ authorization_source: 'authorization_letter' })).toBe(
      'A letter of authorization'
    )
    expect(authorizedByText({ authorization_source: 'self_attestation' })).toBe(
      'Attested by a member'
    )
  })
  it('defaults to ownership, also for a ci_trust entry no trust claims any more', () => {
    expect(authorizedByText({})).toBe('Our organization owns it')
    expect(authorizedByText({ origin: 'ci_trust', managed_by: [] })).toBe(
      'Our organization owns it'
    )
  })
  it('goes through the catalog', () => {
    const t = (k: string) => `[${k}]`
    expect(authorizedByText({ authorization_source: 'ownership' }, t)).toBe(
      '[scope.authorizedBy.ownership]'
    )
  })
})

describe('coversText for repositories', () => {
  const repo = (pattern: string) => coversText({ pattern, target_type: 'repository' })
  it('says nothing more for one repository: its path is the row title', () => {
    expect(repo('git.example.com/shop/demo')).toBe('')
  })
  it('says a wildcard in words', () => {
    expect(repo('git.example.com/shop/*')).toBe('every repository under git.example.com/shop')
  })
})

describe('connectionHref', () => {
  it('opens that connection where a repository is blocked', () => {
    expect(connectionHref('c 1')).toBe(
      '/ci-cd?tab=connections&connection=c%201&connection_tab=newRepos'
    )
  })
  it('opens the list when the connection is unknown', () => {
    expect(connectionHref()).toBe('/ci-cd?tab=connections')
  })
})
