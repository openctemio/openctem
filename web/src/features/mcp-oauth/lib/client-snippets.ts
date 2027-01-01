/**
 * Settings for the special sign-in cases (the bridge that signs in with a code,
 * Gemini CLI with a registered id), built for this instance's endpoint. The
 * usual steps per application are in client-setup.ts.
 */

import { ASKED_SCOPES } from './client-setup'
import { DEFAULT_NAME } from './connection-name'

/** The platform's terminal client id for the device code sign-in. */
export const TERMINAL_CLIENT_ID = 'octc_terminal'

/** A fixed loopback port for clients that need one (SSH forwarding). */
export const CALLBACK_PORT = 33418

export interface Snippets {
  geminiJson: string
  deviceBridge: string
  deviceBridgeJson: string
}

/** Every snippet for the MCP endpoint at url; clientId is the one registered for Gemini CLI. */
export function buildSnippets(url: string, clientId = 'octc_...', name = DEFAULT_NAME): Snippets {
  const json = (v: unknown) => JSON.stringify(v, null, 2)
  const bridgeArgs = [
    '-y',
    'mcp-remote',
    url,
    '--device-code',
    '--static-oauth-client-info',
    JSON.stringify({ client_id: TERMINAL_CLIENT_ID }),
  ]
  return {
    geminiJson: json({
      mcpServers: {
        [name]: {
          httpUrl: url,
          oauth: {
            enabled: true,
            scopes: ASKED_SCOPES,
            clientId,
            redirectUri: `http://localhost:${CALLBACK_PORT}/oauth/callback`,
          },
        },
      },
    }),
    deviceBridge: `npx ${bridgeArgs.slice(0, 5).join(' ')} '${bridgeArgs[5]}'`,
    deviceBridgeJson: json({ mcpServers: { [name]: { command: 'npx', args: bridgeArgs } } }),
  }
}
