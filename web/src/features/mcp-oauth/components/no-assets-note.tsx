'use client'

import { AlertTriangle, LogIn, Users } from 'lucide-react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'

interface NoAssetsNoteProps {
  /** What would see nothing: a key about to be made, or a connection. */
  of: 'key' | 'connection'
  /** The person's role may allow all organization data at sign-in. */
  fullData: boolean
  /** The person may change teams; others are told whom to ask. */
  canJoin: boolean
  /** Switches from a key to signing in with the browser. */
  onSignIn?: () => void
}

/**
 * Why an AI would see nothing, said before it is connected, with the ways out
 * that work for this person. Signing in with the browser is offered only to
 * whom it helps: without a full-data role it would see nothing as well.
 */
export function NoAssetsNote({ of, fullData, canJoin, onSignIn }: NoAssetsNoteProps) {
  const { t } = useTranslation()
  return (
    <div
      role="note"
      className="space-y-3 rounded-md border p-3 text-sm"
      data-testid="mcp-no-assets"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="text-warning mt-0.5 h-4 w-4 shrink-0" aria-hidden />
        <div className="min-w-0 space-y-1">
          <p className="font-medium">
            {of === 'key'
              ? t('mcp.reach.keyNone', 'This key will see 0 assets')
              : t('mcp.reach.connectionNone', 'It will see 0 assets now')}
          </p>
          {/* empty-state-ok: says why the count above is 0, inside a warning */}
          <p className="text-muted-foreground">
            {t('mcp.reach.noTeam', 'You are in no team that has assets.')}{' '}
            {fullData &&
              t(
                'mcp.reach.roleNote',
                'Your role sees every asset, but an AI does not get that by itself.'
              )}
          </p>
        </div>
      </div>
      <div className="flex flex-wrap gap-2 ps-6">
        {fullData && onSignIn && (
          <Button type="button" size="sm" variant="outline" onClick={onSignIn}>
            <LogIn aria-hidden />
            {t('mcp.reach.browser', 'Sign in with the browser')}
          </Button>
        )}
        {canJoin ? (
          <Button asChild size="sm" variant="outline">
            <Link href="/settings/teams">
              <Users aria-hidden />
              {t('mcp.reach.join', 'Join a team')}
            </Link>
          </Button>
        ) : (
          <p>
            {t('mcp.reach.askAdmin', 'Ask an administrator to add you to a team that has assets.')}
          </p>
        )}
      </div>
      {fullData && onSignIn && (
        <p className="text-muted-foreground ps-6 text-xs">
          {t(
            'mcp.reach.browserHint',
            'Signing in with the browser can allow all organization data, for up to 7 days.'
          )}
        </p>
      )}
    </div>
  )
}
