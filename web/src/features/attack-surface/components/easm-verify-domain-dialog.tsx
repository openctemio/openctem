'use client'

/**
 * Prove a domain (research/22 P0-10): the whole proof flow in one add
 * surface, a dialog on a wide screen and a bottom sheet on a phone
 * (`FormDialog`). Three steps in place:
 *
 *   1. Domain: a labelled field, checked before anything is sent; Continue.
 *   2. The TXT record to publish (name and value, each with Copy), Verify
 *      now with its result in place, or Close and verify later.
 *   3. Verified: the status, Done.
 *
 * Opened from the list's "Prove a domain" (empty field), from a search with
 * no match ("Prove example.com", prefilled), from a row's Check (the row's
 * record) and from the scan and scope pages that need a proved domain.
 *
 * Proof is for attack-surface management only: it never lets anyone sign in
 * (SSO domains are set up by a platform administrator). The server is the
 * boundary: it normalizes the domain, refuses public suffixes and shared
 * consumer domains, takes the tenant from the session, limits checks to 10 per
 * hour and audits every step. The client check only stops plain typing
 * mistakes.
 */

import { useState } from 'react'
import { BadgeCheck, Copy } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { FormDialog, FormField, FormStack } from '@/features/shared/components/forms'
import { useTranslation } from '@/context/i18n-provider'
import type { EASMVerifiedDomain } from '@/lib/api/generated'
import { getErrorMessage } from '@/lib/api/error-handler'
import {
  addVerifiedDomain,
  checkVerifiedDomain,
  useEASMVerifiedDomains,
} from '../hooks/use-easm-verified-domains'
import { proofDomainOf } from '../lib/proof-domain'
import { BreakText } from '@/features/shared/components/break-text'

function CopyValue({ label, value }: { label: string; value: string }) {
  const { t } = useTranslation()
  return (
    <div className="space-y-1">
      <div className="text-cap text-muted-foreground">{label}</div>
      <div className="flex items-center gap-1">
        <code className="min-w-0 flex-1 [overflow-wrap:anywhere] rounded bg-muted px-2 py-1 font-mono text-xs">
          <BreakText>{value}</BreakText>
        </code>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t('attackSurface.domainProof.surface.copy', 'Copy {what}', {
            what: label,
          })}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(value)
              toast.success(
                t('attackSurface.domainProof.surface.copied', '{what} copied', { what: label })
              )
            } catch {
              toast.error(t('attackSurface.domainProof.surface.copyFailed', 'Could not copy'))
            }
          }}
        >
          <Copy aria-hidden />
        </Button>
      </div>
    </div>
  )
}

export interface VerifyDomainDialogProps {
  /**
   * null: closed. A string opens the surface: '' at the Domain field, a
   * domain prefills it (or opens its record when the organization has it).
   */
  domain: string | null
  /** The organization's existing row for it, if any. */
  existing?: EASMVerifiedDomain
  onOpenChange: (open: boolean) => void
  /** Called after the row changed (added or checked). */
  onChanged: () => void
}

/**
 * The shared Prove-a-domain surface. Each opening starts fresh (keyed by the
 * domain it opened with), so a caller never sees the last opening's state.
 */
export function VerifyDomainDialog(props: VerifyDomainDialogProps) {
  return <ProveDomainSurface key={props.domain ?? '\u0000closed'} {...props} />
}

function ProveDomainSurface({
  domain,
  existing,
  onOpenChange,
  onChanged,
}: VerifyDomainDialogProps) {
  const { t } = useTranslation()
  const open = domain !== null
  // The organization's rows: a domain it already has opens that row's record
  // instead of a second add the server would refuse.
  const { domains } = useEASMVerifiedDomains(open)
  const [draft, setDraft] = useState(domain ?? '')
  const [fieldError, setFieldError] = useState<string | null>(null)
  const [row, setRow] = useState<EASMVerifiedDomain | undefined>(existing)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The result of the last Verify now, said in place.
  const [notFound, setNotFound] = useState(false)

  const current = row ?? existing
  const verified = current?.status === 'verified'
  const step: 'domain' | 'record' | 'done' = !current ? 'domain' : verified ? 'done' : 'record'

  const close = () => onOpenChange(false)

  const start = async () => {
    const name = proofDomainOf(draft)
    if (!draft.trim()) {
      setFieldError(t('attackSurface.domainProof.domainRequired', 'Enter the domain you own.'))
      return
    }
    if (!name) {
      setFieldError(
        t(
          'attackSurface.domainProof.surface.invalid',
          'Enter a domain name such as example.com, without a path or a port.'
        )
      )
      return
    }
    const have = domains.find((d) => d.domain === name)
    if (have) {
      setRow(have)
      return
    }
    setBusy(true)
    setError(null)
    try {
      setRow(await addVerifiedDomain(name))
      onChanged()
    } catch (e) {
      setError(
        getErrorMessage(
          e,
          t('attackSurface.domainProof.surface.startFailed', 'Could not start the proof')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  const check = async () => {
    if (!current?.id) return
    setBusy(true)
    setError(null)
    try {
      const checked = await checkVerifiedDomain(current.id)
      setRow(checked)
      setNotFound(checked.status !== 'verified')
      onChanged()
    } catch (e) {
      setError(
        getErrorMessage(
          e,
          t('attackSurface.domainProof.surface.checkFailed', 'Could not check the record')
        )
      )
    } finally {
      setBusy(false)
    }
  }

  const name = current?.domain ?? domain ?? ''
  const title =
    step === 'domain'
      ? t('attackSurface.domainProof.prove', 'Prove a domain')
      : t('attackSurface.domainProof.surface.titleFor', 'Prove {domain}', { domain: name })

  // Managed (SSO) rows are read-only here.
  const managed = !!current?.managed

  return (
    <FormDialog
      open={open}
      onOpenChange={(next) => !next && close()}
      title={title}
      description={t(
        'attackSurface.domainProof.surface.description',
        'Show that your organization controls a domain with a DNS TXT record. Names under a proved domain are confirmed as yours without review. This never lets anyone sign in.'
      )}
      onSubmit={() => {
        if (step === 'domain') void start()
        else if (step === 'record' && !managed) void check()
        else close()
      }}
      submitLabel={
        step === 'domain'
          ? t('attackSurface.domainProof.surface.continue', 'Continue')
          : step === 'record' && !managed
            ? t('attackSurface.domainProof.surface.verifyNow', 'Verify now')
            : t('attackSurface.domainProof.surface.done', 'Done')
      }
      cancelLabel={
        step === 'record' && !managed
          ? t('attackSurface.domainProof.surface.later', 'Close and verify later')
          : step === 'domain'
            ? undefined
            : null
      }
      submitting={busy}
      error={error}
      dirty={step === 'domain' && draft.trim() !== (domain ?? '').trim()}
      data-testid="prove-domain-surface"
    >
      <FormStack>
        {step === 'domain' && (
          <FormField
            label={t('attackSurface.domainProof.col.domain', 'Domain')}
            hint={t(
              'attackSurface.domainProof.surface.domainHint',
              'The domain your organization owns, for example example.com. Names under it are covered.'
            )}
            error={fieldError}
          >
            <Input
              value={draft}
              autoComplete="off"
              spellCheck={false}
              inputMode="url"
              placeholder="example.com"
              onChange={(e) => {
                setDraft(e.target.value)
                setFieldError(null)
              }}
            />
          </FormField>
        )}

        {managed && (
          <p className="text-sm text-muted-foreground">
            {t(
              'attackSurface.domainProof.surface.managed',
              'Your platform administrator set up this domain for sign-in and manages it.'
            )}
          </p>
        )}

        {current && !managed && (
          <>
            <p role="status" className="text-sm">
              {verified ? (
                <span className="flex items-center gap-1 text-success">
                  <BadgeCheck className="size-4" aria-hidden />
                  {t(
                    'attackSurface.domainProof.surface.verified',
                    'Proved. It is checked again every 12 hours: keep the record in place.'
                  )}
                </span>
              ) : notFound ? (
                t(
                  'attackSurface.domainProof.surface.notFound',
                  'The record was not found yet. DNS changes can take a while to appear: try again later.'
                )
              ) : current.status === 'failed' ? (
                t(
                  'attackSurface.domainProof.surface.lost',
                  'The record is gone, so names under this domain are no longer confirmed by it. Publish it again, then verify.'
                )
              ) : (
                t(
                  'attackSurface.domainProof.surface.publish',
                  'Add this TXT record at your DNS provider, then verify. You can verify up to 10 times an hour.'
                )
              )}
            </p>
            {!verified && current.instructions && (
              <div className="space-y-3">
                <CopyValue
                  label={t('attackSurface.domainProof.surface.recordName', 'Record name')}
                  value={current.instructions.host ?? ''}
                />
                <CopyValue
                  label={t('attackSurface.domainProof.surface.recordValue', 'Record value')}
                  value={current.instructions.value ?? ''}
                />
              </div>
            )}
          </>
        )}
      </FormStack>
    </FormDialog>
  )
}
