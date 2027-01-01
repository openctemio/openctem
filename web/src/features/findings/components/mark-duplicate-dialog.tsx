'use client'

/**
 * Mark a finding as a duplicate of another finding on the same asset
 * (RFC-043). The finding is folded into the one picked here: that one keeps
 * the stronger status and inherits the comments, retests, evidence, tickets
 * and fingerprints; this one stays as a "duplicate" record that links to it.
 *
 * Only findings on the same asset are offered (the API refuses anything else,
 * as well as findings outside the caller's data scope). A finding never
 * becomes the duplicate of a less severe one: when such a one is picked, the
 * same button offers the other direction and this finding stays. Merging with a false
 * positive or a risk acceptance also needs findings:approve; the API decides.
 */

import { FindingTitleCell } from './cells/finding-title-cell'
import { findingLocation } from '../lib/finding-location'
import { useTranslation } from '@/context/i18n-provider'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { mutate } from '@/lib/swr-mutate'
import { Loader2, Search } from 'lucide-react'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogBody,
} from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Label } from '@/components/ui/label'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { compareSeverity } from '@/lib/severity'
import { getErrorMessage } from '@/lib/api/error-handler'
import { useFindingsApi, useMarkDuplicateApi } from '../api/use-findings-api'
import type { ApiFinding } from '../api/finding-api.types'
import { FindingStatusBadge } from './finding-status-badge'
import type { FindingStatus } from '../types'
import { useSearchQuery } from '@/hooks/use-search-query'

interface MarkDuplicateDialogProps {
  findingId: string
  assetId: string
  /** The severity of this finding; the more severe one of a pair stays. */
  severity: string
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Called with the canonical finding's id after a successful merge. */
  onMarked?: (canonicalId: string) => void
}

/** The page size of the candidate list; a search narrows it. */
const CANDIDATE_PAGE = 50

function candidateTitle(f: ApiFinding): string {
  return f.title || f.rule_name || f.message || f.id
}

export function MarkDuplicateDialog({
  findingId,
  assetId,
  severity,
  open,
  onOpenChange,
  onMarked,
}: MarkDuplicateDialogProps) {
  const { t } = useTranslation()
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState('')
  const searchTerm = useSearchQuery(search).term

  const { data, isLoading } = useFindingsApi(
    {
      asset_id: assetId,
      exclude_statuses: ['duplicate'],
      search: searchTerm || undefined,
      per_page: CANDIDATE_PAGE,
    },
    { enabled: open && !!assetId }
  )
  const candidates = useMemo(
    () => (data?.data ?? []).filter((f) => f.id !== findingId && f.status !== 'duplicate'),
    [data, findingId]
  )

  const { trigger, isMutating } = useMarkDuplicateApi(findingId)

  const picked = candidates.find((f) => f.id === selected)
  // The more severe one stays, so a less severe pick is folded into this one.
  const swapped = picked !== undefined && compareSeverity(severity, picked.severity) < 0

  const close = (next: boolean) => {
    if (!next) {
      setSearch('')
      setSelected('')
    }
    onOpenChange(next)
  }

  async function handleConfirm() {
    if (!picked) return
    try {
      await trigger(swapped ? { duplicate_id: picked.id } : { duplicate_of_id: picked.id })
      toast.success(t('findings.markDuplicate.success', 'Marked as duplicate'), {
        description: t(
          'findings.markDuplicate.successDesc',
          'Its comments, retests, evidence and tickets moved to the finding that stays.'
        ),
      })
      await mutate((key) => typeof key === 'string' && key.startsWith('/api/v1/findings'))
      close(false)
      onMarked?.(swapped ? findingId : picked.id)
    } catch (err) {
      toast.error(
        getErrorMessage(
          err,
          t('findings.markDuplicate.failed', 'Failed to mark the finding as a duplicate')
        )
      )
    }
  }

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('findings.markDuplicate.title', 'Mark as duplicate')}</DialogTitle>
          <DialogDescription>
            {t(
              'findings.markDuplicate.description',
              'Pick the original finding on the same asset. This finding is closed as a duplicate of it; its comments, retests, evidence and tickets move to the original, which keeps the stronger status.'
            )}
          </DialogDescription>
        </DialogHeader>

        <DialogBody>
          <div className="space-y-3">
            <div className="relative">
              <Search
                className="text-muted-foreground absolute top-1/2 left-2.5 h-4 w-4 -translate-y-1/2"
                aria-hidden
              />
              <Input
                role="searchbox"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('findings.markDuplicate.search', 'Search findings on this asset')}
                aria-label={t('findings.markDuplicate.search', 'Search findings on this asset')}
                className="pl-8"
              />
            </div>

            <div className="max-h-72 overflow-y-auto rounded-md border">
              {isLoading ? (
                <div className="text-muted-foreground flex items-center gap-2 p-4 text-sm">
                  <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
                  {t('findings.markDuplicate.loading', 'Loading findings')}
                </div>
              ) : candidates.length === 0 ? (
                <p className="text-muted-foreground p-4 text-sm">
                  {t('findings.markDuplicate.noMatch', 'No other finding on this asset matches.')}
                </p>
              ) : (
                <RadioGroup
                  value={selected}
                  onValueChange={setSelected}
                  aria-label={t('findings.markDuplicate.original', 'Original finding')}
                  className="gap-0"
                >
                  {candidates.map((f) => (
                    <Label
                      key={f.id}
                      htmlFor={`dup-${f.id}`}
                      className="hover:bg-muted/50 flex cursor-pointer items-start gap-3 border-b p-3 font-normal last:border-b-0"
                    >
                      <RadioGroupItem id={`dup-${f.id}`} value={f.id} className="mt-0.5" />
                      {/* One asset: the target line is the place on it (port, path, URL). */}
                      <FindingTitleCell
                        className="flex-1 text-sm"
                        title={candidateTitle(f)}
                        target={findingLocation(f).detail}
                        meta={
                          <span className="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-2 text-xs">
                            <SeverityBadge severity={f.severity} variant="inline" />
                            <FindingStatusBadge status={f.status as FindingStatus} />
                            <span>{f.tool_name}</span>
                          </span>
                        }
                      />
                    </Label>
                  ))}
                </RadioGroup>
              )}
            </div>

            {swapped && (
              <Alert>
                <AlertDescription>
                  {t(
                    'findings.markDuplicate.lessSevere',
                    'The finding you picked is less severe than this one. This finding stays, and the one you picked becomes its duplicate.'
                  )}
                </AlertDescription>
              </Alert>
            )}
          </div>
        </DialogBody>

        <DialogFooter>
          <Button variant="outline" onClick={() => close(false)} disabled={isMutating}>
            {t('common.cancel', 'Cancel')}
          </Button>
          <Button onClick={() => void handleConfirm()} disabled={!picked || isMutating}>
            {isMutating && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
            {swapped
              ? t('findings.markDuplicate.keepMoreSevere', 'Keep the more severe one')
              : t('findings.markDuplicate.title', 'Mark as duplicate')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
