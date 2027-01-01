/**
 * The AI permissions as the role editor shows them: one group named "AI" in
 * three parts, whatever the permission's technical family is. They all belong
 * to the `ai_triage` module of the API.
 */
import { Permission } from '@/lib/permissions/constants'
import type { PermissionModule } from '../types'

export const AI_MODULE_ID = 'ai_triage'

export const AI_PARTS: { id: 'use' | 'knowledge' | 'manage'; permissions: string[] }[] = [
  {
    id: 'use',
    permissions: [Permission.AITriageTrigger, Permission.AIWorkTake, Permission.AITriageRead],
  },
  { id: 'knowledge', permissions: [Permission.AIKnowledgeRead, Permission.AIKnowledgeManage] },
  {
    id: 'manage',
    permissions: [
      Permission.AISettingsRead,
      Permission.AISettingsLimit,
      Permission.AIAccessManage,
      Permission.AIConnectionsManage,
    ],
  },
]

/** Managing AI: picked one by one, never by a bulk button. */
export const AI_MANAGEMENT_PERMISSIONS: readonly string[] = AI_PARTS[2].permissions

/**
 * The names in both languages, so that search finds a permission by either
 * one whatever the console's language. A test holds them to the dictionaries.
 */
export const AI_SEARCH_NAMES: Record<string, [en: string, vi: string]> = {
  'ai_triage:trigger': ['Give findings to AI', 'Giao phát hiện cho AI'],
  'ai_work:take': ['Give work to their own AI app', 'Giao việc cho ứng dụng AI của mình'],
  'ai_triage:read': ['See what AI read and what it cost', 'Xem AI đã đọc gì và tốn bao nhiêu'],
  'ai_knowledge:read': ['Read AI knowledge', 'Đọc kiến thức AI'],
  'ai_knowledge:manage': ['Add and approve AI knowledge', 'Thêm và duyệt kiến thức AI'],
  'ai_settings:read': ['See AI settings', 'Xem cài đặt AI'],
  'ai_settings:limit': ['Pause AI and lower its limits', 'Tạm dừng AI và hạ giới hạn'],
  'ai_access:manage': ['Choose who can use AI', 'Chọn ai được dùng AI'],
  'ai_connections:manage': [
    "See and end people's AI connections",
    'Xem và ngắt kết nối AI của mọi người',
  ],
}

/**
 * With the AI module off its permissions stay on the role pages: those the role
 * holds, so they can be taken away, and the management ones, which are still
 * needed to remove people and end connections.
 */
export function keepAIPermissions(
  shown: PermissionModule[],
  all: PermissionModule[],
  held: readonly string[]
): PermissionModule[] {
  if (shown.some((m) => m.id === AI_MODULE_ID)) return shown
  const ai = all.find((m) => m.id === AI_MODULE_ID)
  const permissions = ai?.permissions.filter(
    (p) => held.includes(p.id) || AI_MANAGEMENT_PERMISSIONS.includes(p.id)
  )
  if (!ai || !permissions?.length) return shown
  const kept = new Set([AI_MODULE_ID, ...shown.map((m) => m.id)])
  return all
    .filter((m) => kept.has(m.id))
    .map((m) => (m.id === AI_MODULE_ID ? { ...ai, permissions } : m))
}
