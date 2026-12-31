import { cookies } from 'next/headers'
import { redirect } from 'next/navigation'
import { legalConfig } from '@/lib/legal'
import { legalSettings } from '@/lib/legal-settings'
import { authProvidersSettings } from '@/lib/auth-providers-settings'
import { AuthProvidersFallback } from '@/features/auth/components/auth-providers-fallback'
import { EntryCard, EntryLine, EntryNote } from '@/components/entry'
import { env } from '@/lib/env'
import { validateRedirectUrl } from '@/lib/redirect'
import { selectTenantHref } from '@/lib/select-tenant-href'
import { hasSessionCookie } from '@/lib/middleware/auth'

// Use refactored LoginForm from features directory
import { LoginForm } from '@/features/auth/components/login-form'
import { LoginHeader } from '@/features/auth/components/login-header'
import { LegalNotice } from '@/features/auth/components/legal-notice'
import { SignUpPrompt } from '@/features/auth/components/sign-up-prompt'
import { isInvitationReturnTo } from '@/features/auth/lib/self-register'

interface LoginPageProps {
  searchParams: Promise<{
    // The page to return to: `next` from the proxy (src/proxy.ts), `redirect`
    // from the client after a session ends, `returnTo` from invitations.
    next?: string
    redirect?: string
    returnTo?: string
    org?: string
    // Set by the step-up dialog for an SSO account: sign in again at the
    // identity provider (it is asked to authenticate the user again).
    reauth?: string
    error?: string
    // Preserved from the invitation flow — when a user clicks an
    // invite link and doesn't have an account, the invitation page
    // redirects to /login?email=alice@co.com&returnTo=/invitations.
    // The login page fills its own e-mail field with it and passes it (and
    // the invitation returnTo) through to the "Sign up" link so the register
    // form can pre-fill it and send the invitation token.
    email?: string
  }>
}

export default async function SignIn({ searchParams }: LoginPageProps) {
  // The sign-in options as the server has them (read with the legal settings):
  // the card renders its final state (provider buttons, sign-up line) on first paint.
  const [legalRec, providers] = await Promise.all([legalSettings(), authProvidersSettings()])
  const legal = legalConfig(legalRec)
  const params = await searchParams
  const returnTo = params.returnTo || params.next || params.redirect
  const redirectTo = validateRedirectUrl(returnTo, '/')

  // Already signed in? The same check as the proxy (cookie present and shaped
  // like a token): if the two disagreed, a cookie the proxy rejects but this
  // page accepts would bounce the browser between them.
  // Signing in again to confirm an action keeps the session until the identity
  // provider has answered, so that page opens for a signed-in person.
  const reauth = params.reauth === '1'
  const cookieStore = await cookies()
  if (!reauth && hasSessionCookie((name) => cookieStore.get(name)?.value)) {
    // User is authenticated - determine where to redirect
    const hasTenant = cookieStore.get(env.cookies.tenant)?.value
    const hasPendingTenants = cookieStore.get(env.cookies.pendingTenants)?.value

    if (hasTenant) {
      // User has selected a team - redirect to dashboard or specified URL
      redirect(redirectTo)
    } else if (isInvitationReturnTo(redirectTo)) {
      // Special case: invitation links — let them through with current auth
      // so the invitation acceptance flow can issue a fresh tenant cookie.
      // Before the picker: it would lose the way back to the invitation.
      redirect(redirectTo)
    } else if (hasPendingTenants) {
      // User has multiple teams but hasn't selected one - redirect to select-tenant
      redirect(selectTenantHref(redirectTo))
    }

    // WARNING: Dangling auth state: refresh_token exists but no tenant cookie and
    // no pendingTenants cookie. This typically happens when the user logged
    // in with a multi-tenant account, walked away from /select-tenant, and
    // the pendingTenants cookie expired before they picked a team.
    //
    // We CANNOT assume "no tenants" here — the user almost certainly has
    // tenants on the server, we just lost the cached list locally. The
    // previous behaviour (redirect to /onboarding/create-team) caused the
    // user to create a duplicate tenant they didn't want.
    //
    // Instead: fall through and render the login form. The user re-enters
    // credentials, /auth/login returns the tenant list fresh, and the
    // normal flow resumes. The dangling refresh_token is harmless — the
    // successful re-login will overwrite it.
  }

  return (
    <AuthProvidersFallback providers={providers}>
      {/* While a second step shows (two-factor), the step's title is the page's. */}
      <EntryCard className="has-[[data-entry-step]]:[&>[data-slot=entry-header]]:hidden has-[[data-entry-step]]:[&>[data-slot=entry-note]]:hidden has-[[data-entry-step]]:[&>[data-slot=entry-line]]:hidden">
        <LoginHeader />
        <LoginForm
          redirectTo={redirectTo}
          orgSlug={params.org}
          reauth={reauth}
          defaultEmail={params.email}
        />
        <EntryNote>
          <LegalNotice kind="signIn" termsUrl={legal.termsUrl} privacyUrl={legal.privacyUrl} />
        </EntryNote>
        {/* Sign-up is offered only when the server allows it, or when the visitor
          came from an invitation (accounts are otherwise created by an
          administrator). */}
        <EntryLine>
          <SignUpPrompt returnTo={returnTo} email={params.email} />
        </EntryLine>
      </EntryCard>
    </AuthProvidersFallback>
  )
}
