'use client'

import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { SettingsSection, SettingsSwitchRow } from '@/features/shared'
import {
  keepOrganizationSetup,
  saveOrganizationSetup,
  type OrganizationSetup,
} from '../api/use-organization-setup'
import { AdminConfirmDialog } from './admin-confirm-dialog'

/**
 * System > Sign-in, the organizations part: whether owners set up their own
 * single sign-on, and the question an upgrade leaves open about it.
 */
export function OrganizationSetupSettings({
  settings,
  canEdit,
  onChanged,
}: {
  settings: OrganizationSetup
  /** False for an administrator who may read but not change it. */
  canEdit: boolean
  onChanged: () => void
}) {
  const { t } = useTranslation()
  // The value being confirmed; null while no dialog is open.
  const [next, setNext] = useState<boolean | null>(null)
  const [open, setOpen] = useState(false)
  const [keeping, setKeeping] = useState(false)

  const ask = (owners: boolean) => {
    setNext(owners)
    setOpen(true)
  }

  const keep = async () => {
    setKeeping(true)
    try {
      await keepOrganizationSetup()
    } catch (e) {
      toast.error(
        e instanceof Error ? e.message : t('admin.confirm.failed', 'The action failed. Try again.')
      )
    } finally {
      setKeeping(false)
      // Also after a refusal: someone else may have answered.
      onChanged()
    }
  }

  const turningOn = next === true
  const allow = t('admin.orgSignIn.allow', 'Allow')

  return (
    <>
      {canEdit && settings.needs_answer && (
        <section
          aria-labelledby="org-sign-in-question"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-4"
        >
          <div className="min-w-0">
            <h2 id="org-sign-in-question" className="text-body font-medium">
              {t('admin.orgSignIn.question', 'May organization owners set up their own sign-in?')}
            </h2>
            <p className="text-cap text-muted-foreground">
              {t(
                'admin.orgSignIn.questionHint',
                'Until now only you could, and nothing changes until you choose.'
              )}
            </p>
          </div>
          <div className="flex gap-2">
            <Button variant="outline" disabled={keeping} onClick={() => void keep()}>
              {t('admin.orgSignIn.keep', 'Keep as it is')}
            </Button>
            <Button disabled={keeping} onClick={() => ask(true)}>
              {allow}
            </Button>
          </div>
        </section>
      )}
      <SettingsSection
        framed
        id="org-sign-in"
        title={t('admin.orgSignIn.section', 'Organizations')}
        description={t('admin.orgSignIn.sectionDesc', 'Who sets up single sign-on.')}
      >
        <SettingsSwitchRow
          label={t('admin.orgSignIn.owners', 'Owners set up their own sign-in')}
          hint={t(
            'admin.orgSignIn.ownersHint',
            'When off, owners see the settings but cannot change them.'
          )}
          checked={settings.owners}
          onCheckedChange={ask}
          disabled={!canEdit}
        />
      </SettingsSection>
      <AdminConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={
          turningOn
            ? t('admin.orgSignIn.onTitle', 'Let owners set up their own sign-in?')
            : t('admin.orgSignIn.offTitle', 'Stop owners from setting up sign-in?')
        }
        description={
          turningOn
            ? t(
                'admin.orgSignIn.onDesc',
                'Owners of every organization can connect their Microsoft or Google Workspace, and every administrator is told.'
              )
            : t(
                'admin.orgSignIn.offDesc',
                'Owners keep seeing their settings but cannot change them, and sign-in that is on stays on.'
              )
        }
        confirmLabel={turningOn ? allow : t('admin.orgSignIn.turnOff', 'Turn off')}
        reasonPlaceholder={
          turningOn
            ? t('admin.orgSignIn.onReason', 'e.g. Customers manage their own directory')
            : t('admin.orgSignIn.offReason', 'e.g. Changes go through our helpdesk now')
        }
        destructive={!turningOn}
        onConfirm={async ({ reason }) => {
          await saveOrganizationSetup({ owners: turningOn, reason, version: settings.version })
          toast.success(t('admin.orgSignIn.saved', 'Saved'))
          onChanged()
        }}
      />
    </>
  )
}
