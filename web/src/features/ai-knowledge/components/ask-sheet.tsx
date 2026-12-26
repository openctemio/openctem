'use client'

import { useState, type FormEvent } from 'react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared'
import { FieldError, fieldErrorProps } from '@/features/shared/components/forms/field-error'
import { useAIAgents } from '@/features/ai-triage/api/use-ai-agents'
import { getErrorMessage } from '@/lib/api/error-handler'
import { STATUS_TONE_TEXT } from '@/lib/status-colors'
import { toDisplayBlock, toDisplayText } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'

import { knowledge, type KnowledgeHit } from '../api/use-ai-knowledge'

const ANY = 'any'

/** Which passages an AI would get for a question. No model is called. */
export function AskSheet({
  draft,
  onClose,
}: {
  /** The open file's own draft; `save` puts what is on the screen into it. */
  draft: { fileId: string; name: string; save: () => Promise<boolean> } | null
  onClose: () => void
}) {
  const { t } = useTranslation()
  const { data: aiAgents } = useAIAgents()
  const [query, setQuery] = useState('')
  const [aiAgent, setAiAgent] = useState(ANY)
  const [withDraft, setWithDraft] = useState(draft !== null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [hits, setHits] = useState<KnowledgeHit[] | null>(null)

  const ask = async (e: FormEvent) => {
    e.preventDefault()
    if (query.trim().length < 2) {
      setError(t('settings.ai.knowledge.ask.short', 'Write a question first.'))
      return
    }
    setBusy(true)
    setError(null)
    try {
      if (withDraft && draft && !(await draft.save()))
        throw new Error(t('settings.ai.knowledge.ask.unsaved', 'The draft could not be saved.'))
      setHits(
        await knowledge.ask(
          query.trim(),
          aiAgent === ANY ? undefined : aiAgent,
          withDraft && draft ? [draft.fileId] : []
        )
      )
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const fieldError = fieldErrorProps('ask-query', error)
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
        <SheetHeader>
          <SheetTitle>{t('settings.ai.knowledge.ask.title', 'Try a question')}</SheetTitle>
          <SheetDescription>
            {t('settings.ai.knowledge.ask.desc', 'See which passages an AI would get.')}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="grid content-start gap-4">
          <form onSubmit={ask} className="grid gap-4">
            <div className="grid gap-2">
              <Label htmlFor="ask-query">{t('settings.ai.knowledge.ask.query', 'Question')}</Label>
              <Input
                id="ask-query"
                role="searchbox"
                value={query}
                maxLength={500}
                autoFocus
                {...fieldError.control}
                onChange={(e) => setQuery(e.target.value)}
              />
              <FieldError {...fieldError.message} />
            </div>
            {aiAgents && aiAgents.length > 0 && (
              <div className="grid gap-2">
                <Label id="ask-by">{t('settings.ai.knowledge.ask.by', 'Asked by')}</Label>
                <Select value={aiAgent} onValueChange={setAiAgent}>
                  <SelectTrigger aria-labelledby="ask-by">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={ANY}>
                      {t('settings.ai.knowledge.ask.any', 'Any AI agent')}
                    </SelectItem>
                    {aiAgents.map((a) => (
                      <SelectItem key={a.id} value={a.id}>
                        {toDisplayText(a.name)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
            {draft && (
              <div className="flex items-center justify-between gap-3">
                <Label htmlFor="ask-draft" className="min-w-0">
                  <span className="grid gap-0.5">
                    <span>{t('settings.ai.knowledge.ask.draft', 'Include my draft')}</span>
                    <span className="truncate text-cap font-normal text-muted-foreground">
                      {t('settings.ai.knowledge.ask.draftHint', 'Only you see the result')}
                    </span>
                  </span>
                </Label>
                <Switch id="ask-draft" checked={withDraft} onCheckedChange={setWithDraft} />
              </div>
            )}
            <div>
              <Button type="submit" disabled={busy}>
                {busy
                  ? t('settings.ai.knowledge.ask.busy', 'Searching…')
                  : t('settings.ai.knowledge.ask.action', 'Search')}
              </Button>
            </div>
          </form>
          <div aria-live="polite">
            {hits?.length === 0 && (
              <EmptyState
                card={false}
                title={t('settings.ai.knowledge.ask.none', 'No passage matches')}
                description={t('settings.ai.knowledge.ask.noneHint', 'An AI would get nothing.')}
              />
            )}
            {hits && hits.length > 0 && (
              <ol className="grid gap-3">
                {hits.map((h, i) => (
                  <li key={i} className="rounded-lg border p-3">
                    <p className="flex flex-wrap items-baseline justify-between gap-2 text-body font-medium">
                      <span className="min-w-0 break-words">{toDisplayText(h.document_title)}</span>
                      {h.draft && (
                        <span className={cn('text-cap', STATUS_TONE_TEXT.accepted)}>
                          {t('settings.ai.knowledge.state.draft', 'Draft')}
                        </span>
                      )}
                    </p>
                    <p className="text-cap text-muted-foreground">
                      {[h.source_name, h.section]
                        .filter(Boolean)
                        .map((x) => toDisplayText(x))
                        .join(', ')}
                    </p>
                    <p className="mt-2 text-dense break-words whitespace-pre-wrap">
                      {toDisplayBlock(h.excerpt)}
                    </p>
                  </li>
                ))}
              </ol>
            )}
          </div>
        </SheetBody>
      </SheetContent>
    </Sheet>
  )
}
