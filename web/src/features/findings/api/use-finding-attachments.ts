/**
 * Files uploaded to a pentest, manual, bug bounty or red team finding.
 * GET /api/v1/attachments?context_type=finding&context_id={id}
 *
 * Goes through the API client (CSRF, tenant and error handling) and surfaces a
 * failure to the caller instead of swallowing it.
 */
import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useTenant } from '@/context/tenant-provider'
import { usePermissions } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions/constants'
import { isUploadSource } from '../lib/upload-sources'

export interface FindingAttachment {
  id: string
  filename: string
  content_type: string
  size: number
  url: string
  created_at?: string
  scan_status?: string
  scan_result?: string
}

export function findingAttachmentsEndpoint(findingId: string): string {
  return `/api/v1/attachments?context_type=finding&context_id=${encodeURIComponent(findingId)}`
}

export function useFindingAttachments(findingId: string | null, source: string | undefined) {
  const { currentTenant } = useTenant()
  const { hasPermission } = usePermissions()
  // A pentest finding's files need pentest:findings:read, the others follow
  // the finding: findings:read. Without it nothing is requested.
  const permission = source === 'pentest' ? Permission.PentestFindingsRead : Permission.FindingsRead
  const enabled =
    !!currentTenant && !!findingId && isUploadSource(source) && hasPermission(permission)
  return useSWR<{ data?: FindingAttachment[] }>(
    enabled ? findingAttachmentsEndpoint(findingId) : null,
    (url: string) => get<{ data?: FindingAttachment[] }>(url),
    { revalidateOnFocus: false }
  )
}
