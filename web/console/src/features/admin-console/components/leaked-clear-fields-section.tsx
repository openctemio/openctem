'use client'

import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { RelativeTime, SettingsBlock, SettingsSection } from '@/features/shared'
import { useAdminSystem } from '../api/use-admin-system'
import { encryptLeakedClearFields, useLeakedClearFields } from '../api/use-platform-settings'
import { ReasonConfirmDialog } from './console-setting-parts'

/**
 * System > Leaked credentials: accounts that an older version imported with
 * extra fields in clear text. Shown only while there are some. Numbers only,
 * never an account. Nothing changes until a super admin confirms a backup and
 * presses the button; pressing again goes on with what is left.
 */
export function LeakedClearFieldsSection({ canEdit }: { canEdit: boolean }) {
  const { t } = useTranslation()
  const id = useId()
  const { data, error, mutate } = useLeakedClearFields()
  const backup = useAdminSystem().data?.backup
  const [backupMade, setBackupMade] = useState(false)
  const [confirmOpen, setConfirmOpen] = useState(false)

  if (error) {
    return (
      <p role="alert" className="text-sm text-destructive">
        {t(
          'admin.leakedFields.countFailed',
          'Could not check old leaked accounts for readable fields. Reload the page to try again.'
        )}
      </p>
    )
  }
  if (!data || data.accounts === 0) return null

  const run = async (reason: string) => {
    const res = await encryptLeakedClearFields({ backup_made: backupMade, reason })
    const done = t(
      'admin.leakedFields.done',
      '{count, plural, one {# account} other {# accounts}} encrypted',
      { count: res.encrypted }
    )
    if (res.left > 0) {
      toast.warning(done, {
        description:
          res.skipped >= res.left
            ? t(
                'admin.leakedFields.skipped',
                '{count, plural, one {# account was} other {# accounts were}} left unchanged: part of it is encrypted with a key this server does not have.',
                { count: res.left }
              )
            : t(
                'admin.leakedFields.left',
                '{count, plural, one {# account is} other {# accounts are}} left. Press the button again to go on.',
                { count: res.left }
              ),
      })
    } else {
      toast.success(done)
    }
    void mutate()
  }

  return (
    <SettingsSection
      framed
      id="leaked-clear-fields"
      title={t('admin.leakedFields.title', 'Old leaked accounts to encrypt')}
      description={t(
        'admin.leakedFields.description',
        '{count, plural, one {# leaked account} other {# leaked accounts}} in {orgs, plural, one {# organization} other {# organizations}} still hold extra fields in clear text in the database. An older version stored them that way. No page shows them.',
        { count: data.accounts, orgs: data.organizations }
      )}
    >
      <SettingsBlock>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground text-pretty">
            {t(
              'admin.leakedFields.effect',
              'After encryption, people who may show leaked passwords can open the fields one at a time. It cannot be undone, and older backups keep the clear text until they are deleted.'
            )}
          </p>
          <p className="text-sm">
            {backup?.reported && backup.last_success_at ? (
              <>
                {t('admin.system.lastBackup', 'Last successful backup')}:{' '}
                <RelativeTime date={backup.last_success_at} />
              </>
            ) : (
              t('admin.leakedFields.noBackup', 'This server knows of no backup.')
            )}
          </p>
          {!data.can_encrypt ? (
            <p className="text-sm">
              {t(
                'admin.leakedFields.noKey',
                'This server has no encryption key. Set APP_ENCRYPTION_KEY first.'
              )}
            </p>
          ) : (
            canEdit && (
              <>
                <div className="flex items-center gap-2">
                  <Checkbox
                    id={id}
                    checked={backupMade}
                    onCheckedChange={(v) => setBackupMade(v === true)}
                  />
                  <Label htmlFor={id}>
                    {t('admin.leakedFields.backupMade', 'I made a backup of the database')}
                  </Label>
                </div>
                <Button disabled={!backupMade} onClick={() => setConfirmOpen(true)}>
                  {t('admin.leakedFields.encrypt', 'Encrypt them')}
                </Button>
              </>
            )
          )}
        </div>
      </SettingsBlock>
      <ReasonConfirmDialog
        open={confirmOpen}
        onOpenChange={setConfirmOpen}
        title={t('admin.leakedFields.confirmTitle', 'Encrypt old leaked accounts?')}
        desc={t(
          'admin.leakedFields.confirmDesc',
          'Applies to every organization. It cannot be undone. Recorded in the admin audit log and sent to every administrator.'
        )}
        confirmText={t('admin.leakedFields.encrypt', 'Encrypt them')}
        onConfirm={run}
      />
    </SettingsSection>
  )
}
