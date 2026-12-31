'use client'

import { Plus } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'

import { useOrgClients } from '../api/connections'
import { buildSnippets } from '../lib/client-snippets'
import { DEFAULT_NAME } from '../lib/connection-name'
import { Text } from './setup-parts'
import { SnippetBlock, ValueRows } from './snippet-block'

export interface RegisterAccess {
  orgName: string
  /** Reads the registered applications (owners and administrators). */
  canReadClients: boolean
  canRegister: boolean
  onRegister: () => void
}

/**
 * The client id of the application the organization registered under this
 * name, for who may read the list. Found by its name only: another
 * application's id would be refused.
 */
export function useRegisteredId(
  access: Pick<RegisterAccess, 'canReadClients'>,
  name?: string
): string | undefined {
  const clients = useOrgClients(access.canReadClients && !!name)
  if (!name) return undefined
  return clients.data?.data.find((c) => c.name.toLowerCase().includes(name.toLowerCase()))
    ?.client_id
}

/**
 * An application that publishes no description of itself signs in with a
 * client id of the organization: shown when it is registered, otherwise how to
 * register it or whom to ask.
 */
export function RegisteredWay({
  endpoint,
  name,
  geminiConfig = false,
  connection = DEFAULT_NAME,
  access,
}: {
  endpoint: string
  /** The application's own name; absent for one we do not know. */
  name?: string
  /** Shows the settings of Gemini CLI, with the client id in place. */
  geminiConfig?: boolean
  /** The name the application keeps the connection under. */
  connection?: string
  access: RegisterAccess
}) {
  const { t } = useTranslation()
  const clients = useOrgClients(access.canReadClients)
  const client = useRegisteredId(access, name)
  const application = name ?? t('mcp.registered.anApplication', 'the application')

  if (access.canReadClients && clients.isLoading) return <Skeleton className="h-16 w-full" />
  return (
    <>
      {client ? (
        <>
          <Text>
            {t(
              'mcp.registered.has',
              'Your organization registered it. Put this client id into its settings and sign in again.'
            )}
          </Text>
          <ValueRows rows={[{ label: t('mcp.own.clientId', 'Client id'), value: client }]} />
        </>
      ) : access.canRegister ? (
        <>
          <Text>
            {t(
              'mcp.registered.register',
              'It needs a client id. Register {application} with the return address it uses, then put the client id into its settings.',
              { application }
            )}
          </Text>
          <Button type="button" size="sm" variant="outline" onClick={access.onRegister}>
            <Plus aria-hidden />
            {t('mcp.registered.button', 'Register the application')}
          </Button>
        </>
      ) : (
        <Text>
          {t(
            'mcp.registered.ask',
            'It needs a client id. Ask an owner or administrator of {org} to register {application} and to send you the id.',
            { org: access.orgName, application }
          )}
        </Text>
      )}
      {geminiConfig && (
        <>
          <Text>
            {t(
              'mcp.registered.gemini',
              'The return address is the one in redirectUri. Add this to ~/.gemini/settings.json, then run /mcp auth {connection}.',
              { connection }
            )}
          </Text>
          <SnippetBlock
            label={t('mcp.connect.configuration', 'Configuration')}
            code={buildSnippets(endpoint, client, connection).geminiJson}
          />
        </>
      )}
    </>
  )
}
