/**
 * The commands for an application on another machine than the browser. Only the
 * applications whose steps we ran from end to end stand here.
 */

import { ASKED_SCOPES, buildSetup, claudeCodeSettings, type ApplicationId } from './client-setup'
import { CALLBACK_PORT } from './client-snippets'
import { DEFAULT_NAME } from './connection-name'
import { CERTIFICATE_FILE } from './installation'

export type TriedElsewhere = 'claude-code' | 'codex' | 'opencode'

/** The variable each of them was run with; the file is one more trusted certificate. */
const VARIABLES: Record<TriedElsewhere, string> = {
  'claude-code': 'NODE_EXTRA_CA_CERTS',
  codex: 'SSL_CERT_FILE',
  opencode: 'NODE_EXTRA_CA_CERTS',
}

export function triedElsewhere(id: ApplicationId): id is TriedElsewhere {
  return id in VARIABLES
}

const HOST = 'you@that-machine'

/** Asks the installation from the other machine; prints 200 when all is well. */
export function reachCommand(address: string): string {
  return `curl -sS -o /dev/null -w '%{http_code}\\n' ${address}/.well-known/oauth-protected-resource/api/v1/mcp`
}

export const COPY_CERTIFICATE = `scp ${CERTIFICATE_FILE} ${HOST}:`

export function trustCommand(id: TriedElsewhere): string {
  return `echo 'export ${VARIABLES[id]}=~/${CERTIFICATE_FILE}' >> ~/.bashrc`
}

/** Connects over SSH and brings a port of that machine to this computer. */
export function forwardCommand(port: number): string {
  return `ssh -L ${port}:127.0.0.1:${port} ${HOST}`
}

/** The port OpenCode waits on for the end of the sign-in. */
export const OPENCODE_PORT = 19876

/** Adds the server and prints the sign-in link instead of opening a browser. */
export function signInCommands(id: TriedElsewhere, endpoint: string, name = DEFAULT_NAME): string {
  if (id === 'claude-code') {
    return [
      `claude mcp add-json --scope user ${name} ${claudeCodeSettings(endpoint)}`,
      `claude mcp login ${name} --no-browser`,
    ].join('\n')
  }
  const { connect } = buildSetup(endpoint, undefined, name)[id]
  return id === 'codex'
    ? `${connect}\ncodex mcp login ${name} --no-browser --scopes ${ASKED_SCOPES.join(',')}`
    : connect!
}

/** Claude Code with the port of the return address fixed, for the SSH way. */
export function forwardedSignIn(endpoint: string, name = DEFAULT_NAME): string {
  return [
    `claude mcp add-json --scope user ${name} ${claudeCodeSettings(endpoint, { callbackPort: CALLBACK_PORT })}`,
    `claude mcp login ${name} --no-browser`,
  ].join('\n')
}

const LOOPBACK = ['localhost', '127.0.0.1', '[::1]']

/**
 * The browser is sent back to a port of its own computer, where an application
 * on another machine does not listen. `host` is the server's reading of `uri`;
 * where the two do not agree the answer is no.
 */
export function returnsToThisComputer(uri: string, host: string): boolean {
  let url: URL
  try {
    url = new URL(uri)
  } catch {
    return false
  }
  return (
    url.protocol === 'http:' &&
    LOOPBACK.includes(url.hostname) &&
    (url.hostname === host || url.hostname === `[${host}]`)
  )
}

/**
 * For an installation whose address is only on its own machine: shows that
 * address to the other machine too. Undefined for every other address.
 */
export function shareLocalAddress(address: string): string | undefined {
  let url: URL
  try {
    url = new URL(address)
  } catch {
    return undefined
  }
  if (!LOOPBACK.includes(url.hostname)) return undefined
  const port = url.port || (url.protocol === 'https:' ? '443' : '80')
  return `ssh -R ${port}:127.0.0.1:${port} ${HOST}`
}
