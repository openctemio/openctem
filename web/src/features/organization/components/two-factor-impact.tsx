'use client'

/**
 * The question asked before a stricter two-factor rule is saved: whom it
 * touches, what it ends, and the saver's own second factor first.
 * Design: server/docs/specs/stricter-two-factor-rule.md
 */

import { useState } from 'react'
import { TriangleAlert } from 'lucide-react'

import { ConfirmDialog } from '@/components/confirm-dialog'
import Link from '@/components/link'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { TEXT_LINK_CLASS } from '@/components/ui/text-link'
import { useTranslation } from '@/context/i18n-provider'
import { useTwoFactorStatus } from '@/features/account/api/use-security'
import { EnableTwoFactorDialog } from '@/features/account/components/two-factor-card'
import { MfaSessionStep } from '@/features/auth/components/mfa-session-step'
import { KeyValueList, type KeyValueItem } from '@/features/shared/components/text-layout'
import { useDisplayUser } from '@/hooks/use-display-user'
import { twoFactorSetupHref } from '@/lib/auth/refresh-failure'
import { navigateAfterSessionChange } from '@/lib/session-navigation'
import { useTwoFactorImpact } from '../api/use-tenant-settings'
import type { SecuritySettings, TwoFactorPeople } from '../types/settings.types'

type Rule = Required<
  Pick<SecuritySettings, 'mfa_required' | 'mfa_required_for_admins' | 'sso_require_mfa_evidence'>
>

/** Whether `next` newly asks someone for a second factor, or for better proof of one. */
export function tightensTwoFactor(saved: Rule, next: Rule): boolean {
  if (!next.mfa_required && !next.mfa_required_for_admins) return false
  return asksMorePeople(saved, next) || asksForProof(saved, next)
}

function asksMorePeople(saved: Rule, next: Rule): boolean {
  return (
    (next.mfa_required && !saved.mfa_required) ||
    (next.mfa_required_for_admins && !saved.mfa_required_for_admins && !saved.mfa_required)
  )
}

function asksForProof(saved: Rule, next: Rule): boolean {
  return next.sso_require_mfa_evidence && !saved.sso_require_mfa_evidence
}

/** Members, narrowed to the people who have to act under `rule`. */
export function peopleToDoHref(rule: Rule): string {
  const params = new URLSearchParams({
    two_factor: 'to_do',
    rule: rule.mfa_required ? 'everyone' : 'admins',
    sso_require_mfa_evidence: String(rule.sso_require_mfa_evidence),
  })
  return `/settings/members?${params.toString()}`
}

interface StricterTwoFactorDialogProps {
  tenantId: string | undefined
  saved: Rule
  rule: Rule
  /** Changes of the same save that weaken sign-in, in the reader's words. */
  weaker: string[]
  /** The server refused the save: the saver has no second factor yet. */
  ownRefused: boolean
  saving: boolean
  revokeKeys: boolean
  onRevokeKeysChange: (v: boolean) => void
  onCancel: () => void
  onConfirm: () => void
  /** The saver set theirs up: a refusal shown before no longer holds. */
  onOwnSetUp: () => void
}

export function StricterTwoFactorDialog({
  tenantId,
  saved,
  rule,
  weaker,
  ownRefused,
  saving,
  revokeKeys,
  onRevokeKeysChange,
  onCancel,
  onConfirm,
  onOwnSetUp,
}: StricterTwoFactorDialogProps) {
  const { t } = useTranslation()
  const { impact, isError, mutate } = useTwoFactorImpact(tenantId, rule)
  const [settingUp, setSettingUp] = useState(false)
  const ownFirst = ownRefused || !!impact?.people?.you_to_do
  const counting = !impact && !isError

  // A save that only asks for more people is the question itself; anything
  // else on top is a list of what changes.
  const plain = weaker.length === 0 && asksMorePeople(saved, rule)
  const title = !plain
    ? t('org.auth.tighten.changeTitle', 'Change the sign-in rules?')
    : rule.mfa_required
      ? t('org.auth.tighten.everyoneTitle', 'Require two-factor for everyone?')
      : t('org.auth.tighten.adminsTitle', 'Require two-factor for owners and administrators?')

  const stricter = [
    asksMorePeople(saved, rule) &&
      (rule.mfa_required
        ? t('org.auth.tighten.everyone', 'Two-factor is required for everyone.')
        : t('org.auth.tighten.admins', 'Two-factor is required for owners and administrators.')),
    asksForProof(saved, rule) &&
      t('org.auth.tighten.proof', 'Your identity provider has to confirm a second factor.'),
  ].filter((s): s is string => !!s)

  return (
    <>
      <ConfirmDialog
        open={!settingUp}
        onOpenChange={(open) => !open && onCancel()}
        title={title}
        desc={
          <div className="space-y-3 text-foreground">
            {!plain && <Part title={t('org.auth.tighten.stricter', 'Stricter')} items={stricter} />}
            {counting ? (
              <Skeleton
                className="h-16 w-full"
                role="status"
                aria-label={t('org.auth.tighten.counting', 'Counting the people')}
              />
            ) : isError && !impact ? (
              <Notice>
                <p className="min-w-0 flex-1">
                  {t(
                    'org.auth.tighten.countFailed',
                    'Could not count the people. Saving still works.'
                  )}
                </p>
                <Button size="sm" variant="outline" onClick={() => void mutate()}>
                  {t('org.auth.tighten.countAgain', 'Try again')}
                </Button>
              </Notice>
            ) : (
              impact?.people && <PeopleRows people={impact.people} rule={rule} />
            )}
          </div>
        }
        confirmText={
          plain ? t('org.auth.tighten.confirm', 'Require') : t('org.auth.tighten.save', 'Save')
        }
        isLoading={saving}
        disabled={counting || ownFirst}
        handleConfirm={onConfirm}
      >
        {!counting && (
          <EndedAccess
            connections={impact?.connections}
            apiKeys={impact?.api_keys}
            revokeKeys={revokeKeys}
            onRevokeKeysChange={onRevokeKeysChange}
          />
        )}
        {weaker.length > 0 && (
          <div className="space-y-2 text-body">
            <Part title={t('org.auth.tighten.weaker', 'Weaker')} items={weaker} />
            <p className="text-cap text-muted-foreground">
              {t('org.auth.tighten.told', 'The owner and administrators are told.')}
            </p>
          </div>
        )}
        {ownFirst && <OwnFirst onSetUp={() => setSettingUp(true)} />}
      </ConfirmDialog>
      {settingUp && (
        <OwnTwoFactorSetUp
          tenantId={tenantId}
          onClose={() => {
            onOwnSetUp()
            void mutate()
            setSettingUp(false)
          }}
        />
      )}
    </>
  )
}

function Part({ title, items }: { title: string; items: string[] }) {
  return (
    <div className="space-y-1">
      <p className="font-medium">{title}</p>
      <ul className="list-disc space-y-1 ps-5">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  )
}

/** Something the reader has to know or do before the rule is saved. */
function Notice({ children }: { children: React.ReactNode }) {
  return (
    <Alert className="border-warning/40 bg-warning/10">
      <TriangleAlert aria-hidden className="text-warning" />
      <AlertDescription className="flex flex-wrap items-center gap-2 text-foreground">
        {children}
      </AlertDescription>
    </Alert>
  )
}

function PeopleRows({ people, rule }: { people: TwoFactorPeople; rule: Rule }) {
  const { t } = useTranslation()
  const items: KeyValueItem[] = []
  if (people.to_do > 0) {
    items.push({
      key: 'to-do',
      label: t('org.auth.tighten.toDo', 'Have to set it up'),
      value: (
        <>
          <span className="block font-medium">
            {t(
              'org.auth.tighten.toDoCount',
              '{total, plural, one {{count} of # person} other {{count} of # people}}',
              { count: people.to_do, total: people.covered }
            )}
          </span>
          <Link
            href={peopleToDoHref(rule)}
            target="_blank"
            rel="noopener"
            className={TEXT_LINK_CLASS.inline}
          >
            {t('org.auth.tighten.seePeople', 'See the people')}
          </Link>
        </>
      ),
    })
  }
  if (people.by_provider > 0) {
    items.push({
      key: 'unchanged',
      label: t('org.auth.tighten.unchanged', 'Nothing changes'),
      value: t(
        'org.auth.tighten.byProvider',
        '{count, plural, one {# person signs in through your identity provider.} other {# people sign in through your identity provider.}}',
        { count: people.by_provider }
      ),
    })
  }
  if (people.cannot > 0) {
    items.push({
      key: 'cannot',
      label: t('org.auth.tighten.cannot', 'Cannot set it up here'),
      value: t(
        'org.auth.tighten.cannotCount',
        '{count} of the {total}. They have no password here and sign in through another organization. That organization has to confirm their two-factor.',
        { count: people.cannot, total: people.to_do }
      ),
    })
  }
  return (
    <>
      {people.to_do === 0 && (
        <p>{t('org.auth.tighten.nobody', 'Everybody it covers already has it.')}</p>
      )}
      {items.length > 0 && <KeyValueList items={items} />}
    </>
  )
}

/** What ends with the rule. An unknown count is said without a number. */
function EndedAccess({
  connections,
  apiKeys,
  revokeKeys,
  onRevokeKeysChange,
}: {
  connections?: number
  apiKeys?: number
  revokeKeys: boolean
  onRevokeKeysChange: (v: boolean) => void
}) {
  const { t } = useTranslation()
  if (connections === 0 && apiKeys === 0) return null
  return (
    <div className="space-y-2 text-body" data-testid="two-factor-ends">
      {connections !== 0 && (
        <p>
          {connections === undefined
            ? t(
                'org.auth.tighten.connectionsUnknown',
                'AI connections of members without two-factor end now.'
              )
            : t(
                'org.auth.tighten.connections',
                '{count, plural, one {# AI connection of a member without two-factor ends now.} other {# AI connections of members without two-factor end now.}}',
                { count: connections }
              )}
        </p>
      )}
      {apiKeys !== 0 && (
        <div className="flex items-start gap-2">
          <Checkbox
            id="two-factor-revoke-keys"
            checked={revokeKeys}
            onCheckedChange={(v) => onRevokeKeysChange(v === true)}
          />
          <Label htmlFor="two-factor-revoke-keys" className="font-normal leading-snug">
            {apiKeys === undefined
              ? t(
                  'org.auth.tighten.keysUnknown',
                  'Also revoke their API keys. Scripts that use them stop.'
                )
              : t(
                  'org.auth.mfa.impactKeys',
                  '{count, plural, one {Also revoke their # API key. Scripts that use it stop.} other {Also revoke their # API keys. Scripts that use them stop.}}',
                  { count: apiKeys }
                )}
          </Label>
        </div>
      )}
    </div>
  )
}

/**
 * The saver would be shut out by their own rule. Somebody whose identity
 * provider owns the second factor cannot set one up here: they sign in again.
 */
function OwnFirst({ onSetUp }: { onSetUp: () => void }) {
  const { t } = useTranslation()
  const { status, isLoading } = useTwoFactorStatus()
  if (status && (status.enabled || !status.supported)) {
    return (
      <Notice>
        <p>
          {t(
            'errors.auth.MFA_IDP_EVIDENCE_REQUIRED',
            'This organization requires your identity provider to confirm a second factor. Sign in again through your identity provider with multi-factor authentication.'
          )}
        </p>
      </Notice>
    )
  }
  return (
    <Notice>
      <p className="min-w-0 flex-1 basis-48">
        {t('org.auth.tighten.ownFirst', 'You have no second factor yet. Set yours up first.')}
      </p>
      <Button size="sm" disabled={isLoading} onClick={onSetUp}>
        {t('org.auth.tighten.setUpNow', 'Set up now')}
      </Button>
    </Notice>
  )
}

/** The saver's own set-up, over the page: the unsaved rule stays as it is. */
function OwnTwoFactorSetUp({
  tenantId,
  onClose,
}: {
  tenantId: string | undefined
  onClose: () => void
}) {
  const { t } = useTranslation()
  const { status, mutate } = useTwoFactorStatus()
  // Decided once: turning it on changes the status while the backup codes are shown.
  const [withPassword] = useState(!!status && !status.enroll_through_session)
  const email = useDisplayUser()?.email
  const done = () => {
    void mutate()
    onClose()
  }
  if (withPassword)
    return (
      <EnableTwoFactorDialog open email={email} onClose={done} onEnabled={() => void mutate()} />
    )
  // The set-up page knows how to sign the person in again.
  const signInAgain = () =>
    navigateAfterSessionChange(twoFactorSetupHref('/settings/sign-in', tenantId))
  return (
    <Dialog open onOpenChange={(open) => !open && done()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            {t('settings.twoFactor.setUpTitle', 'Set up two-factor authentication')}
          </DialogTitle>
          <DialogDescription>
            {t('org.auth.tighten.setUpHint', 'Your change is kept until you save it.')}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <MfaSessionStep
            tenantId={tenantId}
            onComplete={done}
            onSessionExpired={signInAgain}
            onReauthRequired={signInAgain}
            onCancel={done}
          />
        </DialogBody>
      </DialogContent>
    </Dialog>
  )
}
