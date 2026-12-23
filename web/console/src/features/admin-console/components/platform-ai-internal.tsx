'use client'

import { useId, useState } from 'react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsBlock, SettingsField, SettingsRow, SettingsSection } from '@/features/shared'

import { markPlatformAIInternal, unmarkPlatformAIInternal } from '../api/use-platform-settings'
import type { PlatformAISettings } from '../types'
import { ReasonConfirmDialog, SettingChangedLine, handleSaveConflict } from './console-setting-parts'

/**
 * Marks the platform's own model server as internal (API docs:
 * specs/ai-internal-platform-model.md). The mark sends nothing: it lets each
 * organization decide for itself to send this model real data. Another
 * address, or removing the mark, ends every organization's choice.
 */
export function PlatformAIInternal({
  settings,
  canEdit,
  dirty,
  onSaved,
}: {
  settings: PlatformAISettings
  canEdit: boolean
  /** The provider form has unsaved changes: the mark is for the saved address. */
  dirty: boolean
  onSaved: () => void
}) {
  const { t } = useTranslation()
  const id = useId()
  const [runBy, setRunBy] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [asking, setAsking] = useState(false)

  if (!settings.may_be_internal) return null
  const mark = settings.internal

  const save = async (reason: string) => {
    try {
      if (mark) {
        await unmarkPlatformAIInternal({ reason, version: settings.version })
        toast.success(t('admin.ai.internal.removed', 'Mark removed'))
      } else {
        await markPlatformAIInternal({
          run_by: runBy.trim(),
          passes_nothing_on: confirmed,
          reason,
          version: settings.version,
        })
        toast.success(t('admin.ai.internal.saved', 'Marked as internal'))
      }
      setRunBy('')
      setConfirmed(false)
      onSaved()
    } catch (e) {
      if (
        handleSaveConflict(
          e,
          onSaved,
          t(
            'admin.settings.conflict',
            'Another administrator changed this setting. The latest values are shown.'
          )
        )
      )
        return
      throw e
    }
  }

  return (
    <SettingsSection
      framed
      id="platform-ai-internal"
      title={t('admin.ai.internal.title', 'Internal model')}
      description={
        settings.organizations === undefined
          ? t(
              'admin.ai.internal.description',
              'Organizations can then choose to send this model real data. Each decides for itself; until then it gets masked data.'
            )
          : t(
              'admin.ai.internal.descriptionCount',
              '{count, plural, one {# organization} other {# organizations}} can then choose to send this model real data. Each decides for itself; until then it gets masked data.',
              { count: settings.organizations }
            )
      }
      meta={mark && <SettingChangedLine change={mark} />}
    >
      {mark ? (
        <SettingsRow
          label={t('admin.ai.internal.on', 'Marked as internal, run by {name}', {
            name: mark.run_by,
          })}
          hint={t(
            'admin.ai.internal.ends',
            'Another address or provider ends the mark and every organization’s choice.'
          )}
        >
          {canEdit && (
            <Button variant="outline" onClick={() => setAsking(true)} disabled={dirty}>
              {t('admin.ai.internal.remove', 'Remove the mark')}
            </Button>
          )}
        </SettingsRow>
      ) : (
        <SettingsBlock>
          <SettingsField
            id={`${id}-run-by`}
            label={t('admin.ai.internal.runBy', 'Who runs it')}
            hint={
              dirty
                ? t('admin.ai.internal.saveFirst', 'Save the provider first.')
                : t(
                    'admin.ai.internal.runByHint',
                    'Organizations read this name. They never see the address.'
                  )
            }
          >
            {(control) => (
              <Input
                {...control}
                value={runBy}
                maxLength={120}
                onChange={(e) => setRunBy(e.target.value)}
                disabled={!canEdit || dirty}
                autoComplete="off"
              />
            )}
          </SettingsField>
          <div className="flex items-start gap-2">
            <Checkbox
              id={`${id}-control`}
              checked={confirmed}
              onCheckedChange={(v) => setConfirmed(v === true)}
              disabled={!canEdit || dirty}
            />
            <Label htmlFor={`${id}-control`} className="leading-snug font-normal">
              {t(
                'admin.ai.internal.control',
                'This model runs inside our network and passes nothing on'
              )}
            </Label>
          </div>
          {canEdit && (
            <div className="flex justify-end">
              <Button
                onClick={() => setAsking(true)}
                disabled={dirty || !confirmed || runBy.trim() === ''}
              >
                {t('admin.ai.internal.mark', 'Mark as internal')}
              </Button>
            </div>
          )}
        </SettingsBlock>
      )}
      <ReasonConfirmDialog
        open={asking}
        onOpenChange={setAsking}
        title={
          mark
            ? t('admin.ai.internal.removeTitle', 'Remove the internal mark?')
            : t('admin.ai.internal.markTitle', 'Mark this model as internal?')
        }
        desc={
          mark
            ? t(
                'admin.ai.internal.removeDesc',
                'Every organization sends masked data again at once. Marking it again does not bring a choice back.'
              )
            : t(
                'admin.ai.internal.markDesc',
                'Organizations can then choose to send real data to {address}. Recorded in the admin audit log and sent to every administrator.',
                { address: settings.base_url }
              )
        }
        confirmText={
          mark
            ? t('admin.ai.internal.remove', 'Remove the mark')
            : t('admin.ai.internal.mark', 'Mark as internal')
        }
        onConfirm={save}
      />
    </SettingsSection>
  )
}
