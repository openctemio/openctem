import { useLayoutEffect, useRef } from 'react'

/**
 * Keeps what the fields already hold when the page takes over the form. The
 * form is on screen before it is live, and a fast typist or a password manager
 * fills it then. The form's own state starts empty, so the next render would
 * clear the fields. Put the returned ref on the form; `take` is called once
 * for every field that holds something else than the server wrote in it.
 */
export function useTypedEarly(take: (field: HTMLInputElement | HTMLTextAreaElement) => void) {
  const ref = useRef<HTMLFormElement>(null)
  const latest = useRef(take)

  // Before the first paint and in the same task as the take-over, so no key
  // press comes in between.
  useLayoutEffect(() => {
    for (const el of ref.current?.elements ?? []) {
      if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) continue
      if (el.readOnly || el.disabled) continue
      if (!['text', 'email', 'password', 'textarea'].includes(el.type)) continue
      if (el.value !== el.defaultValue) latest.current(el)
    }
  }, [])

  return ref
}
