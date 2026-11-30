/**
 * The branch and tag rule of a CI trust configuration, as the server applies
 * it (server/pkg/domain/cirun/refglob.go and Rules.Admit), so the console can
 * preview what a list admits. Both are tested against
 * server/pkg/domain/cirun/testdata/ref-rules.json.
 *
 * Entries are slash-separated globs: a part "**" matches zero or more whole
 * parts (a trailing one, after a prefix, at least one: "feature/**" does not
 * match "feature"); any other part matches exactly one part ("*", "?" and
 * "[a-z]" never cross a slash). An entry is tried against the full ref
 * ("refs/heads/main") and the short name ("main"; for a pull request
 * "pull/<number>", for a detached GitLab merge request
 * "merge-requests/<number>").
 */

const REGEX_SPECIAL = /[.*+?^${}()|[\]\\/]/g

function escapeLiteral(ch: string): string {
  return ch.replace(REGEX_SPECIAL, '\\$&')
}

/** Go's path.Match for one pattern, or null when the pattern is malformed. */
function globToRegExp(pattern: string): RegExp | null {
  const chars = Array.from(pattern)
  let out = '^'
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i]
    if (c === '*') out += '[^/]*'
    else if (c === '?') out += '[^/]'
    else if (c === '\\') {
      if (i + 1 >= chars.length) return null
      out += escapeLiteral(chars[++i])
    } else if (c === '[') {
      let cls = '['
      i++
      if (chars[i] === '^') {
        cls += '^'
        i++
      }
      let n = 0
      for (;;) {
        if (i >= chars.length) return null
        if (chars[i] === ']' && n > 0) break
        let lo = chars[i]
        if (lo === '-' || lo === ']') return null
        if (lo === '\\') {
          i++
          if (i >= chars.length) return null
          lo = chars[i]
        }
        i++
        let hi = lo
        if (chars[i] === '-') {
          i++
          hi = chars[i]
          if (hi === undefined || hi === ']') return null
          if (hi === '\\') {
            i++
            if (i >= chars.length) return null
            hi = chars[i]
          }
          i++
        }
        if (lo.codePointAt(0)! > hi.codePointAt(0)!) return null
        cls += hi === lo ? escapeLiteral(lo) : `${escapeLiteral(lo)}-${escapeLiteral(hi)}`
        n++
      }
      out += cls + ']'
    } else out += escapeLiteral(c)
  }
  try {
    return new RegExp(out + '$', 'u')
  } catch {
    return null
  }
}

function segMatch(pattern: string, seg: string): boolean {
  const re = globToRegExp(pattern)
  return re !== null && re.test(seg)
}

/** globMatch: iterative, one backtrack point, as on the server. */
export function refMatch(pattern: string, value: string): boolean {
  let pp = pattern.split('/')
  const vv = value.split('/')
  if (pp.length > 1 && pp[pp.length - 1] === '**') pp = [...pp.slice(0, -1), '*', '**']
  let p = 0
  let v = 0
  let star = -1
  let mark = 0
  while (v < vv.length) {
    if (p < pp.length && pp[p] === '**') {
      star = p
      mark = v
      p++
    } else if (p < pp.length && segMatch(pp[p], vv[v])) {
      p++
      v++
    } else if (star >= 0) {
      mark++
      p = star + 1
      v = mark
    } else return false
  }
  while (p < pp.length && pp[p] === '**') p++
  return p === pp.length
}

/** The short name of a ref: the branch of a pull request, else the ref without refs/heads/ or refs/tags/. */
export function refName(ref: string, branch = ''): string {
  if (branch) return branch
  if (ref.startsWith('refs/tags/')) return ref.slice('refs/tags/'.length)
  if (ref.startsWith('refs/heads/')) return ref.slice('refs/heads/'.length)
  return ref
}

export interface RefCheck {
  admitted: boolean
  /** The first entry that admitted the ref; empty when the list is empty or nothing matched. */
  entry: string
}

/** Whether a list of entries admits a job's full ref (and pull request source branch). */
export function checkRefs(entries: string[], ref: string, branch = ''): RefCheck {
  if (entries.length === 0) return { admitted: true, entry: '' }
  const name = refName(ref, branch)
  const hit = entries.find((p) => refMatch(p, ref) || refMatch(p, name))
  return hit === undefined ? { admitted: false, entry: '' } : { admitted: true, entry: hit }
}

/**
 * What a user typed in "Check a branch": a full ref (refs/tags/v1.0) is used
 * as is; a plain name is a branch.
 */
export function checkTypedRef(entries: string[], typed: string): RefCheck {
  const v = typed.trim()
  return checkRefs(entries, v.startsWith('refs/') ? v : `refs/heads/${v}`)
}
