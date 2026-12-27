'use client'

import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { toast } from 'sonner'

import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { BreakAtSlashes, BreakAtSpaces, CodeBlock } from '@/features/shared/components/code-block'
import { copyToClipboard } from '@/lib/clipboard'
import { cn } from '@/lib/utils'

/**
 * Copies value to the clipboard and says so. `icon` shows only the sign, for a
 * button right behind the value it copies; its name stays "Copy <label>".
 */
export function CopyButton({
  value,
  label,
  icon = false,
}: {
  value: string
  label: string
  icon?: boolean
}) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const Sign = copied ? Check : Copy
  const name = t('mcp.connect.copyOf', 'Copy {label}', { label })
  return (
    <Button
      type="button"
      variant={icon ? 'ghost' : 'outline'}
      size={icon ? 'icon-sm' : 'sm'}
      className="shrink-0"
      aria-label={name}
      title={icon ? name : undefined}
      onClick={async () => {
        if (await copyToClipboard(value)) {
          setCopied(true)
          toast.success(t('mcp.connect.copied', '{label} copied', { label }))
          setTimeout(() => setCopied(false), 1500)
        }
      }}
    >
      <Sign className="h-4 w-4" aria-hidden />
      {!icon && <span>{t('mcp.connect.copy', 'Copy')}</span>}
    </Button>
  )
}

/** A labelled block of configuration or commands with a copy button. */
export function SnippetBlock({ label, code }: { label: string; code: string }) {
  return (
    <div className="space-y-2">
      {/* The button stands behind the name of what it copies; on a phone at
          the end of the row, under the thumb. */}
      <div className="flex items-center gap-2 max-md:justify-between">
        <Label>{label}</Label>
        <CopyButton value={code} label={label} />
      </div>
      {/* Focusable, so a keyboard can scroll a word wider than the block. */}
      <CodeBlock
        command
        tabIndex={0}
        role="region"
        aria-label={label}
        className="bg-muted focus-visible:ring-ring rounded-md p-4 focus-visible:ring-2 focus-visible:outline-none"
      >
        {code}
      </CodeBlock>
    </div>
  )
}

export interface ValueRow {
  label: string
  value: string
  /** Not something to copy ("comes from step 1"): plain words, no button. */
  plain?: boolean
}

/** An address breaks after its slashes; a code such as a client id scrolls whole. */
function CopyText({ value }: { value: string }) {
  return /^https?:\/\/\S+$/.test(value) ? (
    <BreakAtSlashes>{value}</BreakAtSlashes>
  ) : (
    <BreakAtSpaces>{value}</BreakAtSpaces>
  )
}

/** Values to fill in somewhere else, each with a copy button right behind it. */
export function ValueRows({ rows }: { rows: ValueRow[] }) {
  return (
    <dl className="divide-y rounded-md border">
      {rows.map((r) => (
        <div key={r.label + r.value} className="px-3 py-2">
          <dt className="text-muted-foreground text-xs">{r.label}</dt>
          <dd className="flex min-h-7 items-center gap-1 max-md:justify-between">
            <span
              className={cn(
                'min-w-0',
                r.plain
                  ? 'text-sm break-words'
                  : 'no-scrollbar overflow-x-auto font-mono text-xs whitespace-pre'
              )}
            >
              {r.plain ? r.value : <CopyText value={r.value} />}
            </span>
            {!r.plain && <CopyButton value={r.value} label={r.label} icon />}
          </dd>
        </div>
      ))}
    </dl>
  )
}
