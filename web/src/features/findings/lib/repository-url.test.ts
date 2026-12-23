import { describe, expect, it } from 'vitest'

import { buildRepositoryCodeUrl, isValidRepositoryUrl, normalizeRepoWebUrl } from './repository-url'

describe('normalizeRepoWebUrl', () => {
  it('converts scp-style SSH to https and strips .git', () => {
    expect(normalizeRepoWebUrl('git@github.com:owner/repo.git')).toBe(
      'https://github.com/owner/repo'
    )
  })

  it('converts ssh:// url-style to https', () => {
    expect(normalizeRepoWebUrl('ssh://git@gitlab.com/group/sub/repo.git')).toBe(
      'https://gitlab.com/group/sub/repo'
    )
  })

  it('strips trailing .git and slash from https clone URLs', () => {
    expect(normalizeRepoWebUrl('https://github.com/owner/repo.git')).toBe(
      'https://github.com/owner/repo'
    )
    expect(normalizeRepoWebUrl('https://github.com/owner/repo/')).toBe(
      'https://github.com/owner/repo'
    )
  })

  it('leaves a clean web URL unchanged', () => {
    expect(normalizeRepoWebUrl('https://github.com/owner/repo')).toBe(
      'https://github.com/owner/repo'
    )
  })
})

describe('buildRepositoryCodeUrl', () => {
  it('builds a GitHub blob URL with a line anchor', () => {
    expect(
      buildRepositoryCodeUrl({
        repositoryUrl: 'https://github.com/owner/repo',
        filePath: 'src/app.ts',
        startLine: 42,
        branch: 'main',
      })
    ).toBe('https://github.com/owner/repo/blob/main/src/app.ts#L42')
  })

  it('links to the tag a finding was seen on, not to the scope it is stored on', () => {
    const link = (repositoryUrl: string) =>
      buildRepositoryCodeUrl({
        repositoryUrl,
        filePath: 'a.ts',
        startLine: 1,
        branch: 'tag:v1.2.0',
      })
    expect(link('https://github.com/owner/repo')).toBe(
      'https://github.com/owner/repo/blob/v1.2.0/a.ts#L1'
    )
    expect(link('https://dev.azure.com/org/project/_git/repo')).toContain('version=GTv1.2.0')
  })

  it('works from an SSH clone URL (previously returned null)', () => {
    expect(
      buildRepositoryCodeUrl({
        repositoryUrl: 'git@github.com:owner/repo.git',
        filePath: 'src/app.ts',
        startLine: 10,
        endLine: 20,
        branch: 'dev',
      })
    ).toBe('https://github.com/owner/repo/blob/dev/src/app.ts#L10-L20')
  })

  it('does not leave a .git in the path for https clone URLs', () => {
    const url = buildRepositoryCodeUrl({
      repositoryUrl: 'https://github.com/owner/repo.git',
      filePath: 'a.ts',
      startLine: 1,
    })
    expect(url).toBe('https://github.com/owner/repo/blob/main/a.ts#L1')
    expect(url).not.toContain('.git')
  })

  it('uses GitLab /-/blob/ path and supports subgroups', () => {
    expect(
      buildRepositoryCodeUrl({
        repositoryUrl: 'https://gitlab.com/group/sub/repo',
        filePath: 'lib/x.go',
        startLine: 5,
        branch: 'main',
      })
    ).toBe('https://gitlab.com/group/sub/repo/-/blob/main/lib/x.go#L5')
  })

  it('returns null without repo url or file path', () => {
    expect(buildRepositoryCodeUrl({ filePath: 'a.ts' })).toBeNull()
    expect(buildRepositoryCodeUrl({ repositoryUrl: 'https://github.com/o/r' })).toBeNull()
  })
})

describe('isValidRepositoryUrl', () => {
  it('accepts https and SSH clone URLs', () => {
    expect(isValidRepositoryUrl('https://github.com/o/r')).toBe(true)
    expect(isValidRepositoryUrl('git@github.com:o/r.git')).toBe(true)
  })

  it('rejects empty and non-repo strings', () => {
    expect(isValidRepositoryUrl()).toBe(false)
    expect(isValidRepositoryUrl('not a url')).toBe(false)
  })
})

describe('buildRepositoryCommitUrl', () => {
  it('links a commit on each platform and refuses bad input', async () => {
    const { buildRepositoryCommitUrl, repositoryUrlFromName } = await import('./repository-url')
    expect(buildRepositoryCommitUrl('https://gitlab.com/acme/app', '67da69d5')).toBe(
      'https://gitlab.com/acme/app/-/commit/67da69d5'
    )
    expect(buildRepositoryCommitUrl('git@github.com:acme/app.git', 'abcdef1')).toBe(
      'https://github.com/acme/app/commit/abcdef1'
    )
    expect(buildRepositoryCommitUrl('javascript:alert(1)', 'abcdef1')).toBeNull()
    expect(buildRepositoryCommitUrl('https://github.com/acme/app', 'main"><x')).toBeNull()
    expect(repositoryUrlFromName('gitlab.com/manhnv-devsecops/django-nv')).toBe(
      'https://gitlab.com/manhnv-devsecops/django-nv'
    )
    expect(repositoryUrlFromName('my repo')).toBeUndefined()
    expect(repositoryUrlFromName('javascript:alert(1)//a/b')).toBeUndefined()
  })
})
