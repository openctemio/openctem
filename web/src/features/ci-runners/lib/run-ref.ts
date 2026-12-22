/** What a run scanned: a pull request, a tag or a branch, with its short name. */
export interface RunRef {
  kind: 'pull_request' | 'tag' | 'branch'
  name: string
}

const TAG_REF = 'refs/tags/'
const TAG_SCOPE = 'tag:'

export function runRef(run: { branch?: string; ref?: string; pull_request?: string }): RunRef {
  if (run.pull_request) return { kind: 'pull_request', name: run.branch || run.ref || '' }
  if (!run.branch && run.ref?.startsWith(TAG_REF)) {
    return { kind: 'tag', name: run.ref.slice(TAG_REF.length) }
  }
  return { kind: 'branch', name: run.branch || run.ref || '' }
}

/** A stored branch name: "tag:v1.2.0" is the scope of a scanned tag. */
export function branchRef(name: string): RunRef {
  return name.startsWith(TAG_SCOPE)
    ? { kind: 'tag', name: name.slice(TAG_SCOPE.length) }
    : { kind: 'branch', name }
}
