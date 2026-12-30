/**
 * Settings for the special sign-in cases (an application on another machine,
 * Gemini CLI with a registered id), built for this instance's endpoint. The
 * usual steps per application are in client-setup.ts.
 */

import { claudeCodeSettings } from './client-setup'

import { ASKED_SCOPES } from './client-setup'

/** The platform's terminal client id for the device code sign-in. */
export const TERMINAL_CLIENT_ID = 'octc_terminal'

/** A fixed loopback port for clients that need one (SSH forwarding). */
export const CALLBACK_PORT = 33418

const SERVER = 'openctem'

export interface Snippets {
  claudeCodeRemote: string
  geminiJson: string
  deviceBridge: string
  deviceBridgeJson: string
  sshForward: string
}

/** Every snippet for the MCP endpoint at url; clientId is the one registered for Gemini CLI. */
export function buildSnippets(url: string, clientId = 'octc_...'): Snippets {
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
    claudeCodeRemote: `claude mcp login ${SERVER} --no-browser`,
    geminiJson: json({
      mcpServers: {
        [SERVER]: {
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
    deviceBridgeJson: json({ mcpServers: { [SERVER]: { command: 'npx', args: bridgeArgs } } }),
    sshForward: [
      `ssh -L ${CALLBACK_PORT}:127.0.0.1:${CALLBACK_PORT} you@your-server`,
      `claude mcp add-json ${SERVER} ${claudeCodeSettings(url, { callbackPort: CALLBACK_PORT })}`,
      `claude mcp login ${SERVER}`,
    ].join('\n'),
  }
}
