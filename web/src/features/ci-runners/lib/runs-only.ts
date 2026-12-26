import { Permission, usePermissions } from '@/lib/permissions'

/**
 * Whether the person may see the CI runs of their repositories and nothing
 * else of CI/CD (scans:ci:runs:read without scans:ci:read). Pipelines,
 * coverage, connections, the gate and break-glass are then left out: the API
 * refuses them.
 */
export function useCIRunsOnly(): boolean {
  const { can } = usePermissions()
  return can(Permission.CIRunsRead) && !can(Permission.CIRead)
}
