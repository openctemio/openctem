'use client'

import * as React from 'react'
import { Check, ChevronDown } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Popover, PopoverAnchor, PopoverContent } from '@/components/ui/popover'
import { isTouchPrimary } from '@/components/ui/touch-focus'
import { cn } from '@/lib/utils'

export interface SuggestInputProps extends Omit<
  React.ComponentProps<typeof Input>,
  'value' | 'onChange' | 'list' | 'role' | 'type'
> {
  value: string
  onValueChange: (value: string) => void
  /** What the list offers; the field takes any other text too. */
  options: readonly string[]
  /** Names the list for a screen reader ("Models"). */
  listLabel: string
  /** Names the button that opens the list ("Show the models"). */
  toggleLabel: string
  /** The person asked for the list (a click, the button, the arrow down), not typing. */
  onOpen?: () => void
  /** The list is on the screen, or no longer. */
  onExpandedChange?: (expanded: boolean) => void
}

/** Every word typed occurs in the option. */
const matches = (option: string, text: string) =>
  text
    .toLowerCase()
    .split(/\s+/)
    .every((word) => option.toLowerCase().includes(word))

/**
 * A text field with a list to choose from. The text is the value: any text
 * stays as typed, and Enter takes a row only when the arrows chose it. Typing
 * searches the list; opened without typing, the list shows everything. The
 * caret never leaves the field (`aria-activedescendant`).
 *
 * For a value that must come from the list use a select or a picker instead.
 */
export function SuggestInput({
  value,
  onValueChange,
  options,
  listLabel,
  toggleLabel,
  onOpen,
  onExpandedChange,
  disabled,
  className,
  onBlur,
  ...props
}: SuggestInputProps) {
  const listId = React.useId()
  const box = React.useRef<HTMLDivElement>(null)
  const field = React.useRef<HTMLInputElement>(null)
  const [open, setOpen] = React.useState(false)
  const [typed, setTyped] = React.useState(false)
  const [active, setActive] = React.useState(-1)

  const rows = React.useMemo(
    () => (typed && value.trim() ? options.filter((o) => matches(o, value.trim())) : options),
    [options, typed, value]
  )
  const expanded = open && !disabled && rows.length > 0
  const at = expanded && active < rows.length ? active : -1

  React.useEffect(() => onExpandedChange?.(expanded), [expanded, onExpandedChange])
  React.useEffect(() => {
    if (at >= 0) document.getElementById(`${listId}-${at}`)?.scrollIntoView?.({ block: 'nearest' })
  }, [at, listId])

  const show = () => {
    if (disabled) return
    setTyped(false)
    setActive(-1)
    setOpen(true)
    onOpen?.()
  }
  const hide = () => {
    setOpen(false)
    setActive(-1)
  }
  const pick = (option: string) => {
    onValueChange(option)
    hide()
  }

  const onKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.nativeEvent.isComposing) return
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (expanded) {
        e.preventDefault()
        const step = e.key === 'ArrowDown' ? 1 : -1
        setActive(at < 0 && step < 0 ? rows.length - 1 : (at + step + rows.length) % rows.length)
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        show()
      }
    } else if (e.key === 'Enter' && expanded) {
      e.preventDefault()
      if (at >= 0) pick(rows[at])
      else hide()
    } else if (e.key === 'Escape' && expanded) {
      e.preventDefault()
      e.stopPropagation()
      hide()
    }
  }

  return (
    <Popover
      open={expanded}
      onOpenChange={(next) => {
        if (!next) hide()
      }}
    >
      <PopoverAnchor asChild>
        <div ref={box} data-slot="suggest-input" className="relative w-full min-w-0">
          <Input
            {...props}
            ref={field}
            role="combobox"
            aria-autocomplete="list"
            aria-expanded={expanded}
            aria-controls={expanded ? listId : undefined}
            aria-activedescendant={at >= 0 ? `${listId}-${at}` : undefined}
            autoComplete="off"
            spellCheck={false}
            value={value}
            disabled={disabled}
            className={cn('pe-9', className)}
            onChange={(e) => {
              onValueChange(e.target.value)
              setTyped(true)
              setActive(-1)
              setOpen(true)
            }}
            onClick={() => {
              if (!expanded) show()
            }}
            onKeyDown={onKeyDown}
            onBlur={(e) => {
              hide()
              onBlur?.(e)
            }}
          />
          {!disabled && (
            <Button
              type="button"
              variant="ghost"
              // As the eye of a password field: 24px in the field, a 44px tall target below 768px.
              size="xs"
              // The arrow down in the field does the same from the keyboard.
              tabIndex={-1}
              aria-label={toggleLabel}
              aria-expanded={expanded}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => {
                // On a touch screen the keyboard would cover the list.
                if (!isTouchPrimary()) field.current?.focus()
                if (expanded) hide()
                else show()
              }}
              className="absolute end-1 top-1/2 -translate-y-1/2 text-muted-foreground"
            >
              <ChevronDown className="size-4" aria-hidden />
            </Button>
          )}
        </div>
      </PopoverAnchor>
      <PopoverContent
        asChild
        side="bottom"
        hideWhenDetached
        className="max-h-[min(16rem,var(--radix-popover-content-available-height))] w-(--radix-popover-trigger-width) min-w-0 overflow-y-auto p-1"
        onOpenAutoFocus={(e) => e.preventDefault()}
        onCloseAutoFocus={(e) => e.preventDefault()}
        onInteractOutside={(e) => {
          if (e.target instanceof Node && box.current?.contains(e.target)) e.preventDefault()
        }}
      >
        <ul
          id={listId}
          role="listbox"
          aria-label={listLabel}
          // Pressing in the list, or on its scroll bar, leaves the caret in the field.
          onMouseDown={(e) => e.preventDefault()}
        >
          {rows.map((o, i) => (
            // a11y-ok: the field keeps the focus; its arrow keys and Enter choose a row.
            <li
              key={o}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === at}
              onClick={() => pick(o)}
              className={cn(
                'flex min-h-8 cursor-pointer items-center gap-2 rounded-sm px-2 py-1 text-body hover:bg-hov max-md:min-h-11',
                i === at && 'bg-accent text-accent-foreground'
              )}
            >
              <span className="min-w-0 flex-1 [overflow-wrap:anywhere]">{o}</span>
              {o === value && <Check className="size-4 shrink-0" aria-hidden />}
            </li>
          ))}
        </ul>
      </PopoverContent>
    </Popover>
  )
}
