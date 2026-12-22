/**
 * Utility functions for building repository code links
 *
 * Supports: GitHub, GitLab, Bitbucket, Azure DevOps
 */

import { branchRef } from '@/features/ci-runners/lib/run-ref'

export interface RepositoryLinkParams {
  /** Repository web URL (e.g., https://github.com/owner/repo) */
  repositoryUrl?: string
  /** File path within the repository */
  filePath?: string
  /** Start line number */
  startLine?: number
  /** End line number (optional, for range highlighting) */
  endLine?: number
  /** Git branch name */
  branch?: string
  /** Git commit SHA */
  commitSha?: string
}

type RepositoryPlatform = 'github' | 'gitlab' | 'bitbucket' | 'azure' | 'unknown'

/**
 * Normalize a repository URL to an https web URL.
 *
 * Stored repository URLs are sometimes clone URLs rather than web URLs:
 *   - SSH scp-style: `git@github.com:owner/repo.git`
 *   - SSH url-style: `ssh://git@github.com/owner/repo.git`
 *   - https clone:   `https://github.com/owner/repo.git`
 * All of these (and a trailing slash) would otherwise break link building
 * (scp-style isn't even a valid URL). Returns an https web URL without the
 * trailing `.git`, or the trimmed input if it can't be normalized.
 */
export function normalizeRepoWebUrl(raw: string): string {
  let url = raw.trim()

  // scp-style SSH: git@host:owner/repo(.git)
  const scp = /^[^@/]+@([^:/]+):(.+)$/.exec(url)
  if (scp && !url.includes('://')) {
    url = `https://${scp[1]}/${scp[2]}`
  } else {
    // url-style ssh:// or git:// → https
    url = url.replace(/^(ssh|git):\/\/(?:[^@/]+@)?/, 'https://')
  }

  // Strip trailing slash, then a trailing `.git`.
  url = url.replace(/\/+$/, '').replace(/\.git$/i, '')
  return url
}

/**
 * Detect repository platform from URL
 */
function detectPlatform(url: string): RepositoryPlatform {
  const hostname = new URL(url).hostname.toLowerCase()

  if (hostname.includes('github')) return 'github'
  if (hostname.includes('gitlab')) return 'gitlab'
  if (hostname.includes('bitbucket')) return 'bitbucket'
  if (hostname.includes('dev.azure.com') || hostname.includes('visualstudio.com')) return 'azure'

  return 'unknown'
}

/**
 * Build line anchor for different platforms
 */
function buildLineAnchor(
  platform: RepositoryPlatform,
  startLine?: number,
  endLine?: number
): string {
  if (!startLine) return ''

  switch (platform) {
    case 'github':
      // GitHub: #L10 or #L10-L20
      return endLine && endLine !== startLine ? `#L${startLine}-L${endLine}` : `#L${startLine}`

    case 'gitlab':
      // GitLab: #L10 or #L10-20
      return endLine && endLine !== startLine ? `#L${startLine}-${endLine}` : `#L${startLine}`

    case 'bitbucket':
      // Bitbucket: #lines-10 or #lines-10:20
      return endLine && endLine !== startLine
        ? `#lines-${startLine}:${endLine}`
        : `#lines-${startLine}`

    case 'azure':
      // Azure DevOps: &line=10 or &line=10&lineEnd=20
      return endLine && endLine !== startLine
        ? `&line=${startLine}&lineEnd=${endLine}`
        : `&line=${startLine}`

    default:
      return `#L${startLine}`
  }
}

/**
 * Build full repository code URL
 *
 * @example
 * ```ts
 * buildRepositoryCodeUrl({
 *   repositoryUrl: 'https://github.com/owner/repo',
 *   filePath: 'src/app.ts',
 *   startLine: 42,
 *   branch: 'main'
 * })
 * // Returns: https://github.com/owner/repo/blob/main/src/app.ts#L42
 * ```
 */
export function buildRepositoryCodeUrl(params: RepositoryLinkParams): string | null {
  const { repositoryUrl, filePath, startLine, endLine, branch, commitSha } = params

  // Need at least repository URL and file path
  if (!repositoryUrl || !filePath) return null

  try {
    // Normalize clone URLs (SSH / trailing .git) to an https web URL first.
    const baseUrl = normalizeRepoWebUrl(repositoryUrl)
    // Reject non-http(s) schemes (e.g. javascript:, data:). The result is
    // rendered as an <a href>, so an unvalidated scheme would be an XSS sink.
    if (!isValidRepositoryUrl(baseUrl)) return null
    const platform = detectPlatform(baseUrl)
    const seenOn = branchRef(branch || 'main')
    const ref = commitSha || seenOn.name

    // Build the URL based on platform
    let codeUrl: string

    switch (platform) {
      case 'github':
        // https://github.com/owner/repo/blob/main/path/to/file.ts#L42
        codeUrl = `${baseUrl}/blob/${ref}/${filePath}`
        break

      case 'gitlab':
        // https://gitlab.com/owner/repo/-/blob/main/path/to/file.ts#L42
        codeUrl = `${baseUrl}/-/blob/${ref}/${filePath}`
        break

      case 'bitbucket':
        // https://bitbucket.org/owner/repo/src/main/path/to/file.ts#lines-42
        codeUrl = `${baseUrl}/src/${ref}/${filePath}`
        break

      case 'azure':
        // https://dev.azure.com/org/project/_git/repo?path=/path/to/file.ts&version=GBmain&line=42
        // GC for commit, GT for tag, GB for branch
        const versionPrefix = commitSha ? 'GC' : seenOn.kind === 'tag' ? 'GT' : 'GB'
        codeUrl = `${baseUrl}?path=/${filePath}&version=${versionPrefix}${ref}`
        break

      default:
        // Unknown platform - try GitHub-like format
        codeUrl = `${baseUrl}/blob/${ref}/${filePath}`
    }

    // Add line anchor
    const lineAnchor = buildLineAnchor(platform, startLine, endLine)
    if (lineAnchor) {
      codeUrl += lineAnchor
    }

    return codeUrl
  } catch {
    // Invalid URL or other error
    return null
  }
}

/**
 * Check if a URL looks like a valid repository URL
 */
export function isValidRepositoryUrl(url?: string): boolean {
  if (!url) return false

  try {
    // Normalize first so SSH / scp-style clone URLs are accepted too.
    const parsed = new URL(normalizeRepoWebUrl(url))
    return ['http:', 'https:'].includes(parsed.protocol)
  } catch {
    return false
  }
}

/**
 * The web URL of a commit, or null for an unusable repository URL or a
 * malformed SHA (the result is rendered as an href).
 */
export function buildRepositoryCommitUrl(
  repositoryUrl: string | undefined,
  sha: string | undefined
): string | null {
  if (!repositoryUrl || !sha || !/^[0-9a-f]{7,64}$/i.test(sha)) return null
  try {
    const base = normalizeRepoWebUrl(repositoryUrl)
    if (!isValidRepositoryUrl(base)) return null
    switch (detectPlatform(base)) {
      case 'gitlab':
        return `${base}/-/commit/${sha}`
      case 'bitbucket':
        return `${base}/commits/${sha}`
      case 'azure':
        return `${base}/commit/${sha}`
      default:
        return `${base}/commit/${sha}`
    }
  } catch {
    return null
  }
}

/**
 * The web URL of a repository asset named "host/owner/repo" (the name CI
 * gives a repository), or undefined when the name is not of that shape.
 */
export function repositoryUrlFromName(name: string | undefined): string | undefined {
  if (!name) return undefined
  const n = name.trim()
  return /^[a-z0-9.-]+\.[a-z]{2,}(:\d{1,5})?(\/[\w.-]+){2,}$/i.test(n) ? `https://${n}` : undefined
}

/** An http(s) URL with a host, or undefined (never a script or data URL in an href). */
export function safeHttpUrl(raw: string | undefined): string | undefined {
  if (!raw) return undefined
  try {
    const u = new URL(raw)
    return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname
      ? u.toString()
      : undefined
  } catch {
    return undefined
  }
}
