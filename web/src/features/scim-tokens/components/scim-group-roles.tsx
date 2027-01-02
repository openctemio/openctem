'use client'

/**
 * Directory group roles (server/docs/architecture/scim-provisioning.md): the
 * role a SCIM group's members get in this organization (admin, member or
 * viewer; the highest match wins). GET/PUT /scim-tokens/group-mappings,
 * owners and administrators; saving asks for a recent second factor (the
 * API's step-up) and re-applies the roles of every current group member.
 * Only the owner may add, change or remove a mapping to admin: the API
 * refuses anyone else, so those rows are locked here for an administrator.
 */

import { useMemo, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import {
  EmptyState,
  ErrorState,
  SettingsBlock,
  SettingsSaveBar,
  SettingsSection,
} from '@/features/shared'
import { getErrorMessage } from '@/lib/api/error-handler'

import { saveScimGroupMappings, useScimGroupMappings } from '../api/use-scim-tokens'
import { roleName } from '@/lib/role-key'

export const GROUP_ROLES = ['admin', 'member', 'remediation_lead', 'remediator', 'viewer'] as const
export type GroupRole = (typeof GROUP_ROLES)[number]

interface Row {
  key: number
  group: string
  role: GroupRole
}

function rowsOf(mappings: Record<string, string> | undefined): Row[] {
  return Object.entries(mappings ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([group, role], i) => ({ key: i, group, role: role as GroupRole }))
}

/** The rows as the API body; blank group names are left out. */
export function mappingsOf(rows: Row[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const r of rows) {
    const g = r.group.trim()
    if (g) out[g] = r.role
  }
  return out
}

function sameMappings(a: Record<string, string>, b: Record<string, string>) {
  const ka = Object.keys(a)
  return ka.length === Object.keys(b).length && ka.every((k) => b[k] === a[k])
}

export function ScimGroupRoles({ isOwner }: { isOwner: boolean }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useScimGroupMappings()
  const saved = useMemo(() => data?.mappings ?? {}, [data])
  const [rows, setRows] = useState<Row[] | null>(null)
  const [nextKey, setNextKey] = useState(1000)
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const current = rows ?? rowsOf(saved)
  const dirty = !sameMappings(mappingsOf(current), saved)
  // An administrator may not touch a saved admin mapping.
  const locked = (r: Row) => !isOwner && saved[r.group.trim()] === 'admin' && r.role === 'admin'

  const update = (key: number, patch: Partial<Row>) =>
    setRows(current.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  const add = () => {
    setRows([...current, { key: nextKey, group: '', role: 'member' }])
    setNextKey((k) => k + 1)
  }
  const remove = (key: number) => setRows(current.filter((r) => r.key !== key))
  const discard = () => {
    setRows(null)
    setSaveError(null)
  }
  const save = async () => {
    setSaving(true)
    setSaveError(null)
    try {
      const res = await saveScimGroupMappings(mappingsOf(current))
      await mutate(res, { revalidate: false })
      setRows(null)
      toast.success(t('settings.scim.groups.saved'))
    } catch (err) {
      const msg = getErrorMessage(err, t('settings.scim.groups.saveError'))
      setSaveError(msg)
      toast.error(msg)
    } finally {
      setSaving(false)
    }
  }

  return (
    <SettingsSection
      framed
      id="scim-group-roles"
      title={t('settings.scim.groups.title')}
      description={t('settings.scim.groups.description')}
      actions={
        !error && !isLoading ? (
          <Button size="sm" variant="outline" onClick={add}>
            <Plus aria-hidden="true" />
            {t('settings.scim.groups.add')}
          </Button>
        ) : undefined
      }
    >
      {error ? (
        <ErrorState
          title={t('settings.scim.groups.errorTitle')}
          error={error}
          onRetry={() => void mutate()}
        />
      ) : isLoading ? null : current.length === 0 ? (
        <EmptyState
          title={t('settings.scim.groups.emptyTitle')}
          description={t('settings.scim.groups.emptyDescription')}
        />
      ) : (
        current.map((r) => {
          const isLocked = locked(r)
          return (
            <SettingsBlock key={r.key}>
              <div
                className="flex min-w-0 flex-wrap items-center gap-2"
                data-testid="group-role-row"
              >
                <Input
                  className="min-w-0 flex-1 basis-48"
                  value={r.group}
                  placeholder={t('settings.scim.groups.groupPlaceholder')}
                  aria-label={t('settings.scim.groups.group')}
                  disabled={isLocked || saving}
                  onChange={(e) => update(r.key, { group: e.target.value })}
                />
                <Select
                  value={r.role}
                  onValueChange={(v) => update(r.key, { role: v as GroupRole })}
                  disabled={isLocked || saving}
                >
                  <SelectTrigger className="w-fit" aria-label={t('settings.scim.groups.role')}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {GROUP_ROLES.map((role) => (
                      <SelectItem key={role} value={role} disabled={role === 'admin' && !isOwner}>
                        {roleName(t, role)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('settings.scim.groups.remove', undefined, {
                    name: r.group || t('settings.scim.groups.group'),
                  })}
                  title={isLocked ? t('settings.scim.groups.ownerOnly') : undefined}
                  disabled={isLocked || saving}
                  onClick={() => remove(r.key)}
                >
                  <Trash2 aria-hidden="true" />
                </Button>
              </div>
            </SettingsBlock>
          )
        })
      )}
      {!isOwner && !error && (
        <p className="text-sm text-muted-foreground">{t('settings.scim.groups.ownerOnly')}</p>
      )}
      <SettingsSaveBar
        dirty={dirty}
        saving={saving}
        onSave={() => void save()}
        onDiscard={discard}
        error={saveError}
      />
    </SettingsSection>
  )
}
