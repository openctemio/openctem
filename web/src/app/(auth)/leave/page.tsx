import { redirect } from 'next/navigation'

import { SamlLeavingPage } from '@/features/auth/components/saml-leaving-page'

type LeavePageProps = {
  searchParams: Promise<Record<string, string | string[] | undefined>>
}

/** Before a SAML sign-in goes to an address an organization entered. */
export default async function LeavePage({ searchParams }: LeavePageProps) {
  const query = await searchParams
  if (typeof query.connection !== 'string' || !query.connection) redirect('/login')
  return (
    <SamlLeavingPage
      connection={query.connection}
      reauth={query.reauth === '1'}
      invitation={query.return === 'invitation'}
      org={typeof query.org === 'string' ? query.org : undefined}
    />
  )
}
