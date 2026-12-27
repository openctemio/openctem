'use client'

import { useEffect, useState } from 'react'

import { prefillEmail } from './prefill-email'

export interface PasswordLink {
  /** '' when the link has none. */
  token: string
  /** The account the link is for; '' for a link that does not name it. */
  email: string
}

/**
 * The one-time token of a password link (/reset-password#token=…&email=…,
 * /set-password#token=…&email=…) and the account it is for. Both are read
 * from the fragment, which the browser never sends to a server, so they stay
 * out of access logs and Referer headers. A link sent before the switch
 * carried the token in the query string; that still works. Either way they are
 * removed from the address bar and the history at once.
 */
export function readPasswordLink(): PasswordLink {
  const hash = new URLSearchParams(window.location.hash.slice(1))
  const fromHash = hash.get('token')
  const fromQuery = new URLSearchParams(window.location.search).get('token')
  if (fromHash !== null || fromQuery !== null) {
    window.history.replaceState(window.history.state, '', window.location.pathname)
  }
  return {
    token: fromHash ?? fromQuery ?? '',
    email: fromHash ? prefillEmail(hash.get('email')) : '',
  }
}

/** Null until the URL has been read (the first render, also on the server). */
export function usePasswordLink(): PasswordLink | null {
  const [link, setLink] = useState<PasswordLink | null>(null)
  useEffect(() => {
    setLink(readPasswordLink())
  }, [])
  return link
}
