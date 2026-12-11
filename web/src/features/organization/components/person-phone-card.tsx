'use client'

import {
  ClampedText,
  DESCRIPTION_LINES,
  TITLE_LINES,
} from '@/features/shared/components/clamped-text'
import type { ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'
import { cn } from '@/lib/utils'
import {
  CARD_FOCUS_CLASS,
  onRowOpenKey,
  rowTabStop,
} from '@/features/shared/components/data-table/row-open'

/**
 * The e-mail address to show under a person's name, or nothing when it would
 * repeat the title: no name, or a name that is the address itself (accounts
 * created by invitation or SSO often carry the address as their name).
 */
export function distinctAddress(
  name: string | null | undefined,
  email: string | null | undefined
): string | undefined {
  const n = name?.trim()
  const e = email?.trim()
  if (!n || !e || n.toLowerCase() === e.toLowerCase()) return undefined
  return e
}

/**
 * A person on a phone (members, invitations):
 *
 *   Example Person ........................................ (...)
 *   person@example.com
 *   Administrator   Active   Two-factor on
 *
 * The title (the name, or the address when there is no name) has the card's
 * width minus the menu's own column, so the menu never covers text; the
 * address is shown once; a long address breaks inside the card. Facts
 * (role, status, badges) share one line and wrap only when they do not fit.
 * A card that opens on a tap but has no menu (nothing the reader may change)
 * ends in a chevron, so the row never stops short of its end.
 */
export function PersonPhoneCard({
  title,
  address,
  facts,
  menu,
  onOpen,
  dimmed = false,
}: {
  title: ReactNode
  address?: ReactNode
  facts?: ReactNode
  menu?: ReactNode
  /** A tap on the card (outside its buttons and links). */
  onOpen?: () => void
  /** A deactivated member: the text is faded. */
  dimmed?: boolean
}) {
  return (
    <div
      data-slot="mobile-card"
      // Keyboard: a card that opens is a tab stop (unless its title is a
      // link), Enter or Space opens it.
      ref={(el) => rowTabStop(el, !!onOpen)}
      className={cn(
        'flex items-start gap-2 px-3 py-3',
        onOpen && cn('cursor-pointer hover:bg-muted/50', CARD_FOCUS_CLASS)
      )}
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('button, a[href], [role="menuitem"]')) return
        onOpen?.()
      }}
      onKeyDown={onOpen ? (e) => onRowOpenKey(e, onOpen) : undefined}
    >
      <div className={cn('min-w-0 flex-1 space-y-1', dimmed && 'opacity-60')}>
        <div
          data-slot="person-card-title"
          className="text-body font-medium [overflow-wrap:anywhere]"
        >
          {typeof title === 'string' ? (
            <ClampedText lines={TITLE_LINES} anywhere>
              {title}
            </ClampedText>
          ) : (
            title
          )}
        </div>
        {address && (
          <div
            data-slot="person-card-address"
            className="text-cap text-muted-foreground [overflow-wrap:anywhere]"
          >
            {/* A stored text (a profile's description) shows three lines at most. */}
            {typeof address === 'string' ? (
              <ClampedText lines={DESCRIPTION_LINES} anywhere>
                {address}
              </ClampedText>
            ) : (
              address
            )}
          </div>
        )}
        {facts && (
          <div
            data-slot="person-card-facts"
            className="flex flex-wrap items-center gap-x-3 gap-y-1"
          >
            {facts}
          </div>
        )}
      </div>
      {menu ? (
        <div className="shrink-0">{menu}</div>
      ) : onOpen ? (
        <ChevronRight
          data-slot="person-card-chevron"
          aria-hidden
          className="size-4 shrink-0 self-center text-muted-foreground rtl:rotate-180"
        />
      ) : null}
    </div>
  )
}
