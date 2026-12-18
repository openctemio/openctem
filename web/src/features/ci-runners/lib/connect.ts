/**
 * Helpers of the "Connect a CI provider" flow and of trust health (api
 * RFC-051): the issuer exactly as tokens carry it, the repository choice as
 * trust rules, pipeline definitions built from project + file + branch, the
 * cause of a failed signature check, and the fix a refused pipeline needs.
 * Rule semantics follow server/pkg/domain/cirun (Rules.Admit, repoMatch).
 */

import routePermissions from '@/config/api-route-permissions.json'
import type { CIProvider, CITokenRefusal, CITrustConfig } from '../types'
import { checkRefs } from './ref-rules'

/**
 * The issuer as it must appear in tokens: https, lower-case host, no
 * trailing slash, no query or fragment. Empty input stays empty (the
 * provider's default issuer applies). Anything that is not a host gives ''.
 */
export function normaliseIssuer(raw: string): string {
  let v = raw.trim()
  if (!v) return ''
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = `https://${v}`
  let u: URL
  try {
    u = new URL(v)
  } catch {
    return ''
  }
  if (!u.hostname || (u.protocol !== 'https:' && u.protocol !== 'http:')) return ''
  const path = u.pathname.replace(/\/+$/, '')
  return `https://${u.host.toLowerCase()}${path}`
}

/** The host part of an issuer ("gitlab.example.com"), '' when unreadable. */
/**
 * Whether a GitLab address (as typed) is a self-managed instance: not empty
 * and not gitlab.com. Only such a connection may accept every project of its
 * GitLab (the API refuses it on a shared issuer, where anyone in the world
 * can create a project).
 */
export function isSelfManagedGitlab(raw: string): boolean {
  const host = issuerHost(normaliseIssuer(raw)).replace(/:\d+$/, '').replace(/\.$/, '')
  return host !== '' && host !== 'gitlab.com' && !host.endsWith('.gitlab.com')
}

export function issuerHost(issuer: string): string {
  try {
    return new URL(issuer).host.toLowerCase()
  } catch {
    return ''
  }
}

/**
 * Whether the platform console manages the private address ranges the
 * platform may reach (its admin route is in the API route map, generated from
 * the API). Until it does, the server setting is the only way.
 */
export function privateRangesInConsole(routes: string[] = Object.keys(routePermissions)): boolean {
  return routes.some((r) => /^\S+ \/api\/v1\/admin\/\S*private-destinations/.test(r))
}

/** Whether an issuer names a private or local host (the platform may be unable to reach it). */
export function looksPrivate(issuer: string): boolean {
  const h = issuerHost(issuer).replace(/:\d+$/, '')
  if (!h) return false
  if (h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan'))
    return true
  const m = h.match(/^(\d+)\.(\d+)\.\d+\.\d+$/)
  if (!m) return false
  const [a, b] = [Number(m[1]), Number(m[2])]
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
}

/** Which repositories a new configuration admits. */
export type RepoChoice = 'group' | 'direct' | 'list'

/**
 * Whether an issuer is shared by everyone (gitlab.com and the other hosted
 * CI services): anyone can run a pipeline there, so a connection must name
 * the organization's own group or organization, and everything inside it is
 * accepted. A self-managed GitLab is the organization's own: a new
 * connection accepts every project of it by default.
 */
export function sharedIssuer(provider: CIProvider, issuer: string): boolean {
  if (provider === 'gitlab') return !isSelfManagedGitlab(issuer)
  if (provider === 'jenkins') return false
  return true
}

/**
 * The owners and repositories rules of a repository choice. One
 * configuration covers any number of groups:
 * - group: every project in each group and its subgroups (a top-level group
 *   is an owner; a subgroup is `group/sub/**`);
 * - direct: projects directly in each group (`group/*`);
 * - list: exactly these projects.
 */
export function repoRules(
  choice: RepoChoice,
  groups: string[],
  projects: string[]
): { owners: string[]; repositories: string[] } {
  if (choice === 'list') return { owners: [], repositories: projects }
  const gs = groups.map((g) => g.trim().replace(/^\/+|\/+$/g, '')).filter(Boolean)
  if (choice === 'direct') return { owners: [], repositories: gs.map((g) => `${g}/*`) }
  return {
    owners: gs.filter((g) => !g.includes('/')),
    repositories: gs.filter((g) => g.includes('/')).map((g) => `${g}/**`),
  }
}

/** Which branches a new configuration admits. */
export type BranchChoice = 'protected' | 'default' | 'all'

/** The refs rule and protected switch of a branch choice. */
export function branchRules(
  choice: BranchChoice,
  defaultBranch: string
): { refs: string[]; require_protected_ref: boolean } {
  if (choice === 'protected') return { refs: [], require_protected_ref: true }
  if (choice === 'default')
    return { refs: [defaultBranch.trim() || 'main'], require_protected_ref: false }
  return { refs: [], require_protected_ref: false }
}

/**
 * The branch choices a provider supports, the default first. Every branch is
 * the default everywhere: refusing work is something a person turns on, and a
 * finding seen only on a feature branch stays out of exposure views anyway.
 * GitLab tokens say whether a ref is protected, so GitLab also offers
 * "Only protected branches" as the tighter choice.
 */
export function branchChoices(provider: CIProvider): BranchChoice[] {
  return provider === 'gitlab' ? ['all', 'protected', 'default'] : ['all', 'default']
}

/** Where a pipeline's top-level configuration file is. */
export type DefinitionCase = 'own' | 'custom' | 'central'

/** The default file of a pipeline definition case. */
export function defaultDefinitionFile(provider: CIProvider, c: DefinitionCase): string {
  if (provider === 'github') return '.github/workflows/openctem.yml'
  return c === 'own' ? '.gitlab-ci.yml' : ''
}

/**
 * A pipeline definition as the token names it.
 * GitLab (ci_config_ref_uri): `host/group/project//path/to/file.yml@refs/heads/main`.
 * GitHub (job_workflow_ref): `owner/repo/.github/workflows/file.yml@refs/heads/main`.
 * `branch` may be a pattern (`*`) or a full ref (`refs/tags/v*`).
 */
export function pipelineDefinition(
  provider: CIProvider,
  { host, project, file, branch }: { host: string; project: string; file: string; branch: string }
): string {
  const p = project.trim().replace(/^\/+|\/+$/g, '')
  const f = file.trim().replace(/^\/+/, '')
  const b = branch.trim() || 'main'
  if (!p || !f) return ''
  const ref = b.startsWith('refs/') ? b : `refs/heads/${b}`
  if (provider === 'gitlab') {
    const h = host.trim() || 'gitlab.com'
    return `${h}/${p}//${f}@${ref}`
  }
  return `${p}/${f}@${ref}`
}

/** Whether a pipeline definition entry has the shape the server accepts (`<path>@<ref>`). */
export function isPipelineDefinition(provider: CIProvider, value: string): boolean {
  const at = value.lastIndexOf('@')
  if (at <= 0 || at === value.length - 1) return false
  const path = value.slice(0, at)
  return provider === 'gitlab' ? path.includes('//') : path.split('/').length >= 3
}

/** Why a sample token's signature could not be checked, as a cause class. */
export type VerifyCause =
  | { kind: 'private_address' }
  | { kind: 'unreachable' }
  | { kind: 'issuer_mismatch'; token: string; configured: string }
  | { kind: 'audience' }
  | { kind: 'expired' }
  | { kind: 'signature' }
  | { kind: 'other' }

/**
 * The cause class of a verification error the API returns as text (the
 * preview's verify_error). Known texts of the server's token check map to a
 * class; anything else is "other" and the text is shown as it is.
 */
export function verifyCause(message: string, configuredIssuer = ''): VerifyCause {
  const m = message.toLowerCase()
  if (m.includes('blocked address') || m.includes('private')) return { kind: 'private_address' }
  const mismatch = message.match(/issuer "([^"]+)" does not match "([^"]+)"/)
  if (mismatch) return { kind: 'issuer_mismatch', token: mismatch[1], configured: mismatch[2] }
  const tokIss = message.match(/\biss(?:uer)?\b[^"]*"([^"]+)"/)
  if (m.includes('issuer') && tokIss && configuredIssuer && tokIss[1] !== configuredIssuer)
    return { kind: 'issuer_mismatch', token: tokIss[1], configured: configuredIssuer }
  if (m.includes('jwks unavailable') || m.includes('discovery') || m.includes('timeout'))
    return { kind: 'unreachable' }
  if (m.includes('aud')) return { kind: 'audience' }
  if (m.includes('expired') || m.includes('exp ')) return { kind: 'expired' }
  if (m.includes('signature') || m.includes('kid') || m.includes('key'))
    return { kind: 'signature' }
  return { kind: 'other' }
}

/** A fix a refused pipeline offers, applied by editing one configuration. */
export type RefusalFix =
  /** `family`: the value is the pattern of the branch's family (`feature/*`). */
  | { kind: 'allowBranch'; value: string; family?: boolean }
  | { kind: 'allowRepository'; value: string }
  | { kind: 'addDefinition'; value: string }
  | { kind: 'openDefinitions' }
  | { kind: 'protectedBranch' }
  /** Approve a project waiting in New repositories (an all-projects connection that holds new projects). */
  | { kind: 'approveProject'; value: string }
  /** Approve the waiting project's whole top-level group. */
  | { kind: 'approveGroup'; value: string }

/** Whether a fix is a decision in New repositories rather than a rules edit. */
export function isNewRepositoryFix(
  fix: RefusalFix
): fix is Extract<RefusalFix, { kind: 'approveProject' | 'approveGroup' }> {
  return fix.kind === 'approveProject' || fix.kind === 'approveGroup'
}

/** The pipeline definition a refusal's message names (the token's exact value), '' when absent. */
export function refusedDefinition(message = ''): string {
  return message.match(/pipeline definition "([^"]+)" is not listed/)?.[1] ?? ''
}

/** The branch name of a ref (`refs/heads/x` -> `x`); tags and others stay full. */
export function branchOf(ref = ''): string {
  return ref.startsWith('refs/heads/') ? ref.slice('refs/heads/'.length) : ref
}

/**
 * The pattern of a branch's family, its folder (`feature/x` -> `feature/*`),
 * '' for a branch without one, a tag or another ref.
 */
export function branchFamily(ref = ''): string {
  if (!ref.startsWith('refs/heads/')) return ''
  const branch = branchOf(ref)
  const slash = branch.lastIndexOf('/')
  return slash > 0 ? `${branch.slice(0, slash)}/*` : ''
}

/** The rules a fix edits (a trust configuration's rules). */
export type FixRules = NonNullable<CITrustConfig['rules']>

/**
 * Whether a fix is already in the rules it would edit, so offering it again
 * would change nothing: the entry is listed, or the rule already admits what
 * the refused job had (its branch, its project), or the rule does not limit.
 */
export function fixApplied(fix: RefusalFix, rules: FixRules, r: CITokenRefusal): boolean {
  switch (fix.kind) {
    case 'allowBranch': {
      const refs = rules.refs ?? []
      return refs.includes(fix.value) || (!!r.ref && checkRefs(refs, r.ref).admitted)
    }
    case 'allowRepository':
      return (
        !!rules.all_repositories ||
        (rules.repositories ?? []).some((p) => p.toLowerCase() === fix.value.toLowerCase()) ||
        configNames({ rules }, fix.value)
      )
    case 'addDefinition':
    case 'openDefinitions': {
      const defs = rules.workflow_refs ?? []
      return defs.length === 0 || (fix.kind === 'addDefinition' && defs.includes(fix.value))
    }
    case 'protectedBranch':
      return !rules.require_protected_ref
    case 'approveProject':
    case 'approveGroup':
      // Admitted once the project or its group is listed, or once the
      // connection accepts new projects (the default).
      return (
        !rules.all_repositories ||
        rules.new_repositories !== 'hold' ||
        configNames({ rules }, r.repository ?? fix.value)
      )
  }
}

/**
 * The fixes a refusal offers, in reason order: one per reason, and for a
 * branch in a folder also its family (`feature/*`). With the rules the fix
 * would edit, a fix already in them is never offered (fixApplied).
 */
export function refusalFixes(r: CITokenRefusal, rules?: FixRules): RefusalFix[] {
  const out: RefusalFix[] = []
  for (const code of r.reasons ?? []) {
    if (code === 'ref_not_allowed' && r.ref) {
      out.push({ kind: 'allowBranch', value: branchOf(r.ref) })
      const family = branchFamily(r.ref)
      if (family) out.push({ kind: 'allowBranch', value: family, family: true })
    } else if ((code === 'repository_not_allowed' || code === 'owner_not_allowed') && r.repository)
      out.push({ kind: 'allowRepository', value: r.repository })
    else if (code === 'workflow_not_allowed') {
      const def = refusedDefinition(r.message) || r.workflow_definition || ''
      out.push(def ? { kind: 'addDefinition', value: def } : { kind: 'openDefinitions' })
    } else if (code === 'ref_not_protected') out.push({ kind: 'protectedBranch' })
    else if (code === 'repository_pending_approval' && r.repository) {
      const project = r.repository.toLowerCase()
      out.push({ kind: 'approveProject', value: project })
      const group = project.split('/')[0]
      if (group && group !== project) out.push({ kind: 'approveGroup', value: group })
    }
  }
  return rules ? out.filter((f) => !fixApplied(f, rules, r)) : out
}

/**
 * Whether the rules already remove every recorded cause of a refusal that
 * the server could not judge again (an old record): each reason is a rule
 * whose fixes are all applied. Only the branch and project rules are read;
 * any other reason keeps it open.
 */
export function causesApplied(r: CITokenRefusal, rules: FixRules): boolean {
  const reasons = r.reasons ?? []
  if (reasons.length === 0) return false
  return reasons.every((code) => {
    if (code === 'ref_not_allowed') return !!r.ref && checkRefs(rules.refs ?? [], r.ref).admitted
    if (code === 'repository_not_allowed' || code === 'owner_not_allowed')
      return (
        !!r.repository && fixApplied({ kind: 'allowRepository', value: r.repository }, rules, r)
      )
    if (code === 'repository_pending_approval')
      return !!r.repository && fixApplied({ kind: 'approveProject', value: r.repository }, rules, r)
    return false
  })
}

function repoMatch(pattern: string, repo: string): boolean {
  if (pattern.endsWith('/**')) return repo.startsWith(pattern.slice(0, -2))
  const ps = pattern.split('/')
  const rs = repo.split('/')
  if (ps.length !== rs.length) return false
  return ps.every((p, i) => {
    const re = new RegExp(
      `^${p
        .replace(/[.+^${}()|[\]\\]/g, '\\$&')
        .replace(/\*/g, '[^/]*')
        .replace(/\?/g, '[^/]')}$`
    )
    return re.test(rs[i])
  })
}

/**
 * Whether a configuration names a repository (by owner or repository rule),
 * so a refusal of that repository belongs to it. Case-insensitive, as the
 * server matches owners and repositories.
 */
export function configNames(
  c: Pick<CITrustConfig, 'provider' | 'rules'>,
  repository: string,
  provider?: string
): boolean {
  if (provider && c.provider !== provider) return false
  const repo = repository.toLowerCase()
  if (!repo) return false
  const owner = repo.split('/')[0]
  const r = c.rules ?? {}
  if ((r.owners ?? []).some((o) => o.toLowerCase() === owner)) return true
  return (r.repositories ?? []).some((p) => repoMatch(p.toLowerCase(), repo))
}

/** The refusals that belong to a configuration (it names the repository). */
export function refusalsOf(c: CITrustConfig, list: CITokenRefusal[]): CITokenRefusal[] {
  return list.filter((r) => configNames(c, r.repository ?? '', r.provider))
}
