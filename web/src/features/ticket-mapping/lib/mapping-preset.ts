import type { MappingPreset } from '../components/create-mapping-dialog'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,31}$/i
const ISSUE_TYPE_ID = /^\d{1,20}$/

/** A destination named in the URL (?new=1&integration=&kind=&project=&type=),
 *  from the integration's issue types; every value is checked. */
export function presetFromParams(p: URLSearchParams | null): MappingPreset | undefined {
  if (!p || p.get('new') !== '1') return undefined
  const integrationId = p.get('integration') ?? ''
  const kind = p.get('kind')
  const projectKey = p.get('project') ?? ''
  const issueTypeId = p.get('type') ?? ''
  if (
    !UUID.test(integrationId) ||
    (kind !== 'finding' && kind !== 'task') ||
    !PROJECT_KEY.test(projectKey) ||
    !ISSUE_TYPE_ID.test(issueTypeId)
  ) {
    return undefined
  }
  return { integrationId, kind, projectKey: projectKey.toUpperCase(), issueTypeId }
}
