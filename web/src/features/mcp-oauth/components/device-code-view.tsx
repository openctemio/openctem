'use client'

import { useState, type FormEvent, type ReactNode } from 'react'
import { useRouter } from 'next/navigation'
import { Loader2 } from 'lucide-react'

import { EntryBanner, EntryCard, EntryHeader } from '@/components/entry'
import Link from '@/components/link'
import { withOrg } from '@/lib/org-link'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'

import { OrganizationChooser } from '@/features/tenant/components/organization-chooser'
import { focusFirstInvalid } from '@/features/shared/components/forms/field-error'
import { ConsentError, enterDeviceCode } from '../api/consent'
import { formatUserCodeInput, normalizeUserCode } from '../lib/device-code'
import { useOrganizationChoice } from '../lib/use-organization-choice'
import { OrganizationRefused } from './organization-refused'

/**
 * /oauth/device: the person types the code a terminal shows (an AI
 * assistant signing in from an SSH session, a container or another
 * machine). The code makes the request theirs; the consent page then shows
 * where the terminal asked from and lets them decide. There is deliberately
 * no link that fills the code in: typing it is what tells a person's own
 * sign-in from one someone asks them to approve.
 */
export function DeviceCodeView() {
  const { t } = useTranslation()
  const router = useRouter()
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ReactNode>(null)
  // Whether the last edit held characters the field left out.
  const [dropped, setDropped] = useState(false)

  // A refusal of the code belongs to the organization it was sent to.
  const { currentTenant, tenantId, tenants, isSwitching, refused, notes, choose } =
    useOrganizationChoice(() => setError(null))
  const several = tenants.length > 1

  const normalized = normalizeUserCode(code)

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    // Enter in the field while another organization is chosen sends nothing.
    if (refused || isSwitching) return
    if (!normalized) {
      // The field leaves out characters a code never has (vowels, digits).
      // Someone who typed such a code typed a wrong one, not a short one:
      // do not answer "enter the 8 characters" to the 8 they entered.
      setError(
        dropped
          ? t(
              'mcp.device.invalid',
              'This code is not valid. Check the code your terminal shows; a code works once and expires after 10 minutes.'
            )
          : t('mcp.device.malformed', 'Enter the 8 characters your terminal shows.')
      )
      focusFirstInvalid(e.currentTarget)
      return
    }
    setBusy(true)
    setError(null)
    try {
      const { id, org } = await enterDeviceCode(normalized)
      const page = `/oauth/consent?request=${encodeURIComponent(id)}`
      router.push(org ? withOrg(page, org) : page)
    } catch (err: unknown) {
      const status = err instanceof ConsentError ? err.status : 0
      if (status === 429) {
        setError(t('mcp.device.tooMany', 'Too many attempts. Wait a minute and try again.'))
      } else if (status === 403) {
        // The API refuses for either switch with one answer; name both and
        // where they are, so a member knows whom to ask and an
        // administrator where to go.
        setError(
          <>
            {t(
              'mcp.device.disabled',
              'Your organization does not let a terminal connect: AI assistants are off, or terminal sign-in with a code is. An administrator can turn them on.'
            )}{' '}
            <Link href="/settings/mcp" className="underline underline-offset-4">
              {t('mcp.device.disabledLink', 'Outside AI apps (MCP)')}
            </Link>
          </>
        )
      } else {
        setError(
          t(
            'mcp.device.invalid',
            'This code is not valid. Check the code your terminal shows; a code works once and expires after 10 minutes.'
          )
        )
      }
      setBusy(false)
    }
  }

  return (
    <EntryCard>
      <EntryHeader
        title={t('mcp.device.title', 'Connect a terminal')}
        description={t(
          'mcp.device.description',
          'Enter the code your AI assistant shows in its terminal. You will see where the request came from before anything is connected.'
        )}
      />
      <form
        method="post"
        onSubmit={(e) => void submit(e)}
        noValidate
        className="flex flex-col gap-3.5"
      >
        {several && (
          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium">
              {t('mcp.consent.organization', 'Organization')}
            </span>
            <OrganizationChooser
              organizations={tenants}
              value={refused?.id ?? tenantId ?? ''}
              currentId={tenantId}
              fallbackName={currentTenant?.name}
              notes={notes}
              onChange={(id) => void choose(id)}
              disabled={isSwitching || busy}
            />
          </div>
        )}
        {refused && (
          <OrganizationRefused
            organization={tenants.find((o) => o.id === refused.id)}
            code={refused.code}
            returnTo="/oauth/device"
          />
        )}
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="device-user-code">{t('mcp.device.codeLabel', 'Code')}</Label>
          <Input
            id="device-user-code"
            value={code}
            onChange={(e) => {
              const next = formatUserCodeInput(e.target.value)
              const typed = e.target.value.replace(/[\s-]/g, '').length
              setDropped(typed > next.replace('-', '').length)
              setCode(next)
            }}
            placeholder="XXXX-XXXX"
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            inputMode="text"
            maxLength={9}
            className="font-mono tracking-widest"
            aria-describedby={several ? undefined : 'device-user-code-hint'}
            aria-invalid={error ? true : undefined}
            disabled={busy}
            autoFocus
          />
          {!several && (
            <p id="device-user-code-hint" className="text-cap text-muted-foreground">
              {currentTenant?.name
                ? t('mcp.device.orgHint', 'It will connect to {org}, as you.', {
                    org: currentTenant.name,
                  })
                : t(
                    'mcp.device.noOrgHint',
                    'It will connect to your current organization, as you.'
                  )}
            </p>
          )}
        </div>
        <EntryBanner
          tone="warn"
          title={t('mcp.device.warningTitle', 'Only enter a code you asked for')}
        >
          {t(
            'mcp.device.warning',
            'Use a machine you control, and only right after you started the sign-in. Never enter a code someone sent you or asked you to type.'
          )}
        </EntryBanner>
        {error && (
          <EntryBanner tone="danger" role="alert">
            {error}
          </EntryBanner>
        )}
        {!refused && (
          <Button variant="signal" type="submit" className="w-full" disabled={busy || isSwitching}>
            {busy && <Loader2 className="size-4 animate-spin" aria-hidden />}
            {t('mcp.device.continue', 'Continue')}
          </Button>
        )}
      </form>
    </EntryCard>
  )
}
