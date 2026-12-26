import * as React from 'react'
import { Eye, EyeOff } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from './ui/button'
import { Input } from './ui/input'

type PasswordInputProps = Omit<React.InputHTMLAttributes<HTMLInputElement>, 'type'> & {
  ref?: React.Ref<HTMLInputElement>
  /**
   * A new password is chosen here: warn about letters and spaces the person
   * may not have meant to type. The warning never refuses the password.
   */
  choosing?: boolean
  /**
   * The password was refused at sign-in: the same hints, about what is typed
   * in the field. They are worked out here, never from the server's answer.
   */
  refused?: boolean
}

export function PasswordInput({
  className,
  disabled,
  ref,
  choosing = false,
  refused = false,
  onKeyDown,
  onKeyUp,
  onBlur,
  ...props
}: PasswordInputProps) {
  const [showPassword, setShowPassword] = React.useState(false)
  const [capsLock, setCapsLock] = React.useState(false)
  const { t } = useTranslation()

  const readCapsLock = (e: React.KeyboardEvent<HTMLInputElement>) =>
    // A key event a browser extension or autofill makes up has no modifier state.
    setCapsLock(e.getModifierState?.('CapsLock') === true)

  const value = (choosing || refused) && typeof props.value === 'string' ? props.value : ''
  const hints = [
    capsLock && t('auth.password.capsLock', 'Caps Lock is on.'),
    /[^ -~]/.test(value) &&
      t(
        'auth.password.otherLetters',
        'This password has accented or other non-English letters. If you did not mean to type them, turn off your typing method and type it again.'
      ),
    value !== value.trim() &&
      t(
        'auth.password.outerSpace',
        'This password starts or ends with a space. If you did not mean to type it, remove it.'
      ),
  ].filter((hint): hint is string => Boolean(hint))

  return (
    <div className={className}>
      <div className="relative rounded-md">
        {/* The kit field (32px, 36 on entry pages, 44 below 768px); its end
            padding keeps the toggle's box clear of the text at every size. */}
        <Input
          type={showPassword ? 'text' : 'password'}
          className="pe-9"
          ref={ref}
          disabled={disabled}
          onKeyDown={(e) => {
            readCapsLock(e)
            onKeyDown?.(e)
          }}
          onKeyUp={(e) => {
            readCapsLock(e)
            onKeyUp?.(e)
          }}
          onBlur={(e) => {
            setCapsLock(false)
            onBlur?.(e)
          }}
          {...props}
        />
        <Button
          type="button"
          variant="ghost"
          disabled={disabled}
          aria-label={
            showPassword
              ? t('auth.password.hide', 'Hide password')
              : t('auth.password.show', 'Show password')
          }
          // A compact 24px toggle inside the field; a 44px touch target below 768px.
          size="xs"
          className="text-muted-foreground absolute end-1 top-1/2 -translate-y-1/2 rounded-md"
          onClick={() => setShowPassword((prev) => !prev)}
        >
          {showPassword ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
        </Button>
      </div>
      {/* Always present, so a screen reader announces a hint that appears. */}
      <div
        role="status"
        className={cn('text-dense text-warning space-y-1', hints.length > 0 && 'mt-1.5')}
      >
        {hints.map((hint) => (
          <p key={hint}>{hint}</p>
        ))}
      </div>
    </div>
  )
}
