'use client'

import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  useSyncExternalStore,
  type ClipboardEvent,
  type ComponentProps,
  type Ref,
} from 'react'
import { Eye, EyeOff } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'

export interface SecretFieldProps extends Omit<
  ComponentProps<typeof Input>,
  'type' | 'autoComplete' | 'spellCheck' | 'autoCorrect' | 'autoCapitalize'
> {
  /**
   * A value is already stored on the server. The field stays empty (a stored
   * secret is never read back) and says so; leaving it empty keeps the value.
   */
  stored?: boolean
}

/**
 * How this browser hides what is typed: as hidden text, or in a password
 * field where it cannot hide text. `undecided` is the server's drawing: the
 * field takes no typing until the browser has answered.
 */
type Hiding = 'undecided' | 'text' | 'password'

const hidingHere = (): Hiding =>
  typeof CSS !== 'undefined' && CSS.supports?.('-webkit-text-security', 'disc')
    ? 'text'
    : 'password'
const hidingOnServer = (): Hiding => 'undecided'
const neverChanges = () => () => {}

const refuse = (e: ClipboardEvent) => e.preventDefault()

/** The position (from 1) of the first character outside printable ASCII, or 0. */
const firstUnusual = (v: string) => [...v].findIndex((c) => !/^[ -~]$/.test(c)) + 1

const assign = (ref: Ref<HTMLInputElement> | undefined, el: HTMLInputElement | null) => {
  if (typeof ref === 'function') return ref(el)
  if (ref) ref.current = el
}

/** Empties the element through the browser's own setter, so React hears it. */
function empty(el: HTMLInputElement) {
  if (el.readOnly || el.value === '') return
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(el, '')
  el.dispatchEvent(new Event('input', { bubbles: true }))
}

/**
 * A field for a secret the user types (an access key, a token, a password
 * for a connection), with a Show value / Hide value button for what was just
 * typed. It never shows a stored value: the server does not return one. For a
 * secret the server shows once after creating it, use `OneTimeSecretField`
 * (masked, reveal, copy).
 *
 * It is a text field with hidden text, not a password field: a browser takes
 * every password field for a sign-in and mixes keys up with saved passwords
 * (docs/ui/secret-field.md). For the same reason it is never in one form with
 * a password of a person, which uses `PasswordInput`.
 *
 * The value is hidden at every opening and again when the field or the page
 * is left, and the field is emptied when the page is closed or the form goes.
 */
export function SecretField({
  stored,
  placeholder,
  className,
  disabled,
  readOnly,
  ref,
  value,
  onInput,
  onBlur,
  'aria-describedby': describedBy,
  ...props
}: SecretFieldProps) {
  const { t } = useTranslation()
  const noteId = useId()
  const root = useRef<HTMLDivElement>(null)
  const field = useRef<HTMLInputElement | null>(null)
  const [shown, setShown] = useState(false)
  const [ownUnusual, setOwnUnusual] = useState(0)
  const hiding = useSyncExternalStore(neverChanges, hidingHere, hidingOnServer)
  const hiddenText = hiding !== 'password' && !shown
  const unusual = typeof value === 'string' ? firstUnusual(value) : ownUnusual

  const setField = useCallback(
    (el: HTMLInputElement | null) => {
      field.current = el
      return assign(ref, el)
    },
    [ref]
  )

  useEffect(() => {
    const el = field.current
    if (!el) return
    const onLeave = () => {
      setShown(false)
      empty(el)
    }
    const onVisibility = () => document.visibilityState === 'hidden' && setShown(false)
    window.addEventListener('pagehide', onLeave)
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.removeEventListener('pagehide', onLeave)
      document.removeEventListener('visibilitychange', onVisibility)
      if (!el.isConnected) el.value = ''
    }
  }, [])

  useEffect(() => {
    if (process.env.NODE_ENV === 'production') return
    const form = root.current?.closest('form, [role=dialog]')
    if (form?.querySelector('[autocomplete=current-password], [autocomplete=new-password]')) {
      throw new Error(
        'A SecretField and a password of a person need separate forms: the browser mixes them up.'
      )
    }
  }, [])

  const note = shown
    ? t('common.secret.visibleNote', 'Visible on screen until you leave the field.')
    : hiding === 'password'
      ? null
      : t('common.secret.hiddenNote', 'Hidden on screen. A screen reader may read it.')

  return (
    <div
      ref={root}
      data-slot="secret-field"
      className="w-full min-w-0"
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget)) setShown(false)
      }}
    >
      <div className="relative">
        <Input
          {...props}
          {...(value !== undefined && { value })}
          ref={setField}
          type={shown || hiding !== 'password' ? 'text' : 'password'}
          autoComplete="off"
          spellCheck={false}
          autoCorrect="off"
          autoCapitalize="none"
          disabled={disabled}
          readOnly={readOnly || hiding === 'undecided'}
          aria-describedby={[describedBy, note && noteId].filter(Boolean).join(' ') || undefined}
          onInput={(e) => {
            setOwnUnusual(firstUnusual(e.currentTarget.value))
            onInput?.(e)
          }}
          onBlur={onBlur}
          {...(hiddenText && { onCopy: refuse, onCut: refuse })}
          placeholder={
            placeholder ?? (stored ? t('common.secret.stored', 'Stored, never shown') : undefined)
          }
          className={cn('pe-9', hiddenText && '[-webkit-text-security:disc]', className)}
        />
        <Button
          type="button"
          variant="ghost"
          size="xs"
          disabled={disabled}
          className="absolute end-1 top-1/2 -translate-y-1/2"
          aria-pressed={shown}
          aria-label={
            shown ? t('common.secret.hide', 'Hide value') : t('common.secret.show', 'Show value')
          }
          title={
            shown ? t('common.secret.hide', 'Hide value') : t('common.secret.show', 'Show value')
          }
          // The field keeps the focus, so leaving it is always noticed.
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            setShown((s) => !s)
            field.current?.focus()
          }}
        >
          {shown ? <EyeOff aria-hidden /> : <Eye aria-hidden />}
        </Button>
      </div>
      {note && (
        <p id={noteId} className={shown ? 'mt-1 text-cap text-muted-foreground' : 'sr-only'}>
          {note}
        </p>
      )}
      <div aria-live="polite">
        {unusual > 0 && (
          <p className="mt-1 text-cap text-warning">
            {t(
              'common.secret.unusualCharacter',
              'Character {position} is not a plain letter, digit or symbol. A typing method may have changed it. Use Show value to check.',
              { position: unusual }
            )}
          </p>
        )}
      </div>
    </div>
  )
}
