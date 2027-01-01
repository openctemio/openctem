import { readFileSync, readdirSync } from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'

import enCommon from '@/lib/i18n/dictionaries/en/common.json'
import enOrg from '@/lib/i18n/dictionaries/en/org.json'
import viCommon from '@/lib/i18n/dictionaries/vi/common.json'
import viOrg from '@/lib/i18n/dictionaries/vi/org.json'
import { AllPermissions, PRIVILEGED_PERMISSIONS } from '@/lib/permissions/constants'
import { permissionName } from '@/lib/permissions/permission-name'

import { AI_PARTS, AI_SEARCH_NAMES, AI_MANAGEMENT_PERMISSIONS } from '../ai-permissions'
import { viewOnlyPermissionIds, writeActionPermissionIds } from '../permission-kind'
import { permissionMatches } from '../permission-text'
import type { PermissionModule } from '../../types'

const ids = [
  'ai:work:assign',
  'ai:work:assign_own',
  'ai:runs:read',
  'ai:knowledge:read',
  'ai:knowledge:manage',
  'ai:settings:read',
  'ai:settings:limit',
  'ai:access:manage',
  'ai:connections:manage',
]

const dictionaries = {
  en: { ...enCommon, ...enOrg } as Record<string, string>,
  vi: { ...viCommon, ...viOrg } as Record<string, string>,
}

const server = path.resolve(__dirname, '../../../../../../server/pkg/domain/permission')

describe('AI permissions', () => {
  it('lists the nine of them in three parts, all named in constants.ts', () => {
    expect(AI_PARTS.flatMap((p) => p.permissions)).toEqual(ids)
    expect(AI_PARTS.map((p) => p.id)).toEqual(['use', 'knowledge', 'manage'])
    for (const id of ids) expect(AllPermissions, id).toContain(id)
  })

  it('has a name, a description and a row line in both languages, none saying triage', () => {
    for (const id of ids) {
      const key = id.replace(/:/g, '.')
      for (const [lang, d] of Object.entries(dictionaries)) {
        for (const k of [
          `common.permission.code.${key}`,
          `common.permission.opens.${key}`,
          `org.aiRights.line.${key}`,
        ]) {
          expect(d[k], `${lang} ${k}`).toBeTruthy()
          expect(d[k], `${lang} ${k}`).not.toMatch(/triage|phân loại/i)
        }
      }
      expect(AI_SEARCH_NAMES[id]).toEqual([
        dictionaries.en[`common.permission.code.${key}`],
        dictionaries.vi[`common.permission.code.${key}`],
      ])
      expect(permissionName(id)).toBe(dictionaries.en[`common.permission.code.${key}`])
    }
    expect(dictionaries.vi['common.permission.code.ai.work.assign_own']).toBe(
      'Giao việc cho ứng dụng AI của mình'
    )
  })

  it('no text that speaks of AI says triage', () => {
    const root = path.resolve(__dirname, '../../../../lib/i18n/dictionaries')
    const left: string[] = []
    for (const lang of ['en', 'vi']) {
      for (const file of readdirSync(path.join(root, lang))) {
        const d = JSON.parse(readFileSync(path.join(root, lang, file), 'utf8'))
        for (const [k, v] of Object.entries(d as Record<string, unknown>)) {
          if (/\bAI\b/.test(String(v)) && /triag|phân loại/i.test(String(v)))
            left.push(`${lang} ${k}`)
        }
      }
    }
    expect(left).toEqual([])
  })

  it('search finds one by the Vietnamese name, the English name and the key', () => {
    const t = (_k: string, fallback: string) => fallback
    const p = { id: 'ai:access:manage', name: 'Choose who can use AI', description: '' }
    for (const q of ['chọn ai được', 'who can use', 'ai:access:', 'ai_access:'])
      expect(permissionMatches(t, p, q), q).toBe(true)
    expect(permissionMatches(t, p, 'sensor')).toBe(false)
  })

  it('mirrors the privileged list of the server', () => {
    const names = readFileSync(path.join(server, 'permission.go'), 'utf8')
    const value = new Map(
      [...names.matchAll(/^\s*(\w+)\s+Permission = "([^"]+)"/gm)].map((m) => [m[1], m[2]])
    )
    const list = readFileSync(path.join(server, 'privileged.go'), 'utf8')
      .match(/privilegedPermissions = \[\]Permission\{([\s\S]*?)\n\}/)![1]
      .replace(/\/\/.*$/gm, '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((n) => value.get(n))
    expect([...PRIVILEGED_PERMISSIONS].sort()).toEqual(list.sort())
  })

  it('bulk buttons leave the AI management and the privileged permissions alone', () => {
    const aiModule: PermissionModule = {
      id: 'ai_triage',
      name: 'AI',
      description: '',
      icon: '',
      display_order: 1,
      is_active: true,
      permissions: [...ids, ...PRIVILEGED_PERMISSIONS].map((id) => ({
        id,
        module_id: 'ai_triage',
        name: id,
        description: '',
        is_active: true,
        view_only: id.endsWith(':read'),
      })),
    }
    const blocked = [...AI_MANAGEMENT_PERMISSIONS, ...PRIVILEGED_PERMISSIONS]
    for (const picked of [
      writeActionPermissionIds([aiModule]),
      viewOnlyPermissionIds([aiModule]),
    ]) {
      expect(picked.filter((id) => blocked.includes(id))).toEqual([])
    }
    expect(writeActionPermissionIds([aiModule])).toEqual(
      expect.arrayContaining(['ai:work:assign', 'ai:knowledge:manage'])
    )
  })
})
