/** `?reason=` of a sign-in page: this browser is signed out, the API did not confirm it. */
export const SIGN_OUT_UNCONFIRMED = 'sign_out_unconfirmed'

let signedOutHere = false

/** This page's own sign-out: running or done (true), or refused (false). */
export function setSignedOutHere(value: boolean): void {
  signedOutHere = value
}

export function isSignedOutHere(): boolean {
  return signedOutHere
}
