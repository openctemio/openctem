/**
 * The random value that ties an unlock's confirmation to the dialog that asked
 * for it: it goes with the unlock and again with the action, and the server
 * keeps only its hash. A security key is given the hash alone.
 */
const BYTES = 32

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')

export function newConfirmNonce(): string {
  return hex(crypto.getRandomValues(new Uint8Array(BYTES)))
}

export async function confirmNonceHash(nonce: string): Promise<string> {
  const sum = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(nonce))
  return hex(new Uint8Array(sum))
}
