import type { ReactNode } from 'react'
import {
  ClampedText,
  DESCRIPTION_LINES,
  TITLE_LINES,
} from '@/features/shared/components/clamped-text'

/**
 * One way to sign in, in the Account > Security lists (connected sign-in
 * methods, organization sign-in): an icon, a name, status lines and the
 * action on the right. Names and lines come from data (an organization's
 * name, its provider's display name), so text is clamped: two lines for the
 * name, three for a line, the rest behind "Show more".
 */
export function SignInMethodRow({
  icon,
  title,
  lines,
  action,
  testId,
}: {
  icon: ReactNode
  title: ReactNode
  lines?: ReactNode[]
  action?: ReactNode
  testId?: string
}) {
  return (
    <li
      className="flex items-center justify-between gap-4 border-t border-border-subtle py-3.5"
      data-testid={testId}
    >
      <div className="flex min-w-0 items-center gap-3">
        <span className="shrink-0 [&>svg]:h-5 [&>svg]:w-5">{icon}</span>
        <div className="min-w-0 space-y-0.5">
          {typeof title === 'string' ? (
            <ClampedText lines={TITLE_LINES} className="font-medium">
              {title}
            </ClampedText>
          ) : (
            <span className="font-medium">{title}</span>
          )}
          {lines?.map((line, i) =>
            typeof line === 'string' ? (
              <ClampedText
                key={i}
                as="p"
                lines={DESCRIPTION_LINES}
                className="text-sm text-muted-foreground"
              >
                {line}
              </ClampedText>
            ) : (
              <p key={i} className="text-sm text-muted-foreground">
                {line}
              </p>
            )
          )}
        </div>
      </div>
      {action}
    </li>
  )
}
