'use client'

/**
 * "Is it in scope?": a drawer (a bottom sheet on a phone) that answers, for
 * each target, Tested / Not decided / Waiting / Never touched, and shows the
 * steps a scan goes through and the one that stopped it (RFC-054 §6.4). It
 * asks the one authority, POST /scope/check, a dry run of the active-probe
 * gate: read-only, tenant-scoped, no DNS or network call from the platform,
 * nothing dispatched or audited. Refused targets show the fixes the server
 * offers the caller (the same rows as the scan dialog).
 *
 * The check runs when the user presses Check (not while typing), with at most
 * SCOPE_CHECK_TOOL_MAX targets. A link can open it filled in
 * (`/scope?check=app.example.com`, see `scopeCheckHref` in lib/scope-check-link); it then checks once.
 * Hidden without scope:read.
 */

import { useEffect, useId, useRef, useState } from 'react'
import { ScanSearch } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { useTranslation } from '@/context/i18n-provider'
import { DetailHeader, DetailSheet } from '@/features/shared/components/detail-sheet-layout'
import { normalizeCheckTargets, useScopeCheck } from '../api/use-scope-check'
import { ScopeCheckList } from './scope-check-results'

/** Targets one check takes from the field (one request). */
export const SCOPE_CHECK_TOOL_MAX = 50

/** The field's lines as targets: trimmed, de-duplicated, at most the cap. */
export function checkToolTargets(text: string): string[] {
  return normalizeCheckTargets(text.split(/[\n,]+/)).slice(0, SCOPE_CHECK_TOOL_MAX)
}

interface ScopeCheckToolProps {
  /**
   * A `?check=` link's value (comma-separated targets, may be empty); null
   * without one. Each new value opens the drawer, fills it and checks once.
   */
  request?: string | null
  /** The drawer closed (the page drops `?check=`). */
  onClosed?: () => void
}

export function ScopeCheckTool({ request = null, onClosed }: ScopeCheckToolProps) {
  const { t } = useTranslation()
  const id = useId()
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const [checked, setChecked] = useState<string[]>([])
  const fieldRef = useRef<HTMLTextAreaElement>(null)
  const { results: data, error, isLoading, available, recheck } = useScopeCheck(checked)

  // A link (or the palette) asked for a check: open, fill and check once per value.
  const handled = useRef<string | null>(null)
  useEffect(() => {
    if (request === null || request === handled.current) return
    handled.current = request
    const targets = checkToolTargets(request)
    setText(targets.join('\n'))
    setChecked(targets)
    setOpen(true)
  }, [request])

  if (!available) return null

  const typed = checkToolTargets(text)
  const tooMany = normalizeCheckTargets(text.split(/[\n,]+/)).length > SCOPE_CHECK_TOOL_MAX
  const results = checked.length > 0 ? (data ?? []) : []
  const title = t('scope.check.title', 'Is it in scope?')

  const onOpenChange = (next: boolean) => {
    setOpen(next)
    if (!next) {
      handled.current = null
      onClosed?.()
    }
  }

  return (
    <>
      <Button
        variant="outline"
        size="sm"
        data-testid="scope-check-tool"
        onClick={() => setOpen(true)}
      >
        <ScanSearch className="h-4 w-4" />
        {title}
      </Button>
      <DetailSheet
        open={open}
        onOpenChange={onOpenChange}
        width="xl"
        initialFocus={() => (checked.length > 0 ? null : fieldRef.current)}
        header={
          <DetailHeader
            title={title}
            meta={[
              t(
                'scope.check.subtitle',
                'What a scan would do with each target, and why. Nothing is sent to the targets.'
              ),
            ]}
            onClose={() => onOpenChange(false)}
          />
        }
      >
        <form
          className="flex flex-col gap-3"
          data-testid="scope-check-drawer"
          onSubmit={(e) => {
            e.preventDefault()
            if (typed.length === 0) return
            const same = typed.join('\n') === checked.join('\n')
            setChecked(typed)
            if (same) void recheck()
          }}
        >
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-targets`}>
              {t('scope.check.targets', 'Targets, one per line')}
            </Label>
            <Textarea
              id={`${id}-targets`}
              ref={fieldRef}
              className="font-mono"
              rows={3}
              value={text}
              spellCheck={false}
              autoCapitalize="off"
              placeholder={'app.example.com\n192.0.2.15'}
              onChange={(e) => setText(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              {tooMany
                ? t('scope.check.tooMany', 'The first {n} targets are checked.', {
                    n: SCOPE_CHECK_TOOL_MAX,
                  })
                : t('scope.check.hint', 'Names, addresses, ranges or URLs.')}
            </p>
          </div>
          <div>
            <Button type="submit" size="sm" disabled={typed.length === 0}>
              {isLoading ? t('scope.check.checking', 'Checking…') : t('scope.check.run', 'Check')}
            </Button>
          </div>
          {error ? (
            <p role="alert" className="text-sm text-destructive">
              {t('scope.check.failed', 'Could not check the targets. Try again.')}
            </p>
          ) : results.length > 0 ? (
            <div aria-live="polite">
              <ScopeCheckList
                results={results}
                showAllowed
                showPath
                onApplied={() => void recheck()}
              />
            </div>
          ) : null}
        </form>
      </DetailSheet>
    </>
  )
}
