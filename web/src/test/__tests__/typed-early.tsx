import type { ReactElement } from 'react'
import { render } from '@testing-library/react'
import { renderToString } from 'react-dom/server'
import { expect } from 'vitest'

/**
 * A page as the browser gets it: the server's HTML is on screen, `fill` types
 * into it, and only then does React take it over.
 */
export function renderTypedEarly(ui: ReactElement, fill: (container: HTMLElement) => void) {
  const container = document.createElement('div')
  container.innerHTML = renderToString(ui)
  document.body.appendChild(container)
  // The browser sends nothing on Enter while the form's own button is disabled.
  const button = () => container.querySelector('button[type="submit"]')
  expect(button(), 'the form cannot be sent before the page is live').toBeDisabled()
  fill(container)
  const view = render(ui, { container, hydrate: true })
  expect(button()).toBeEnabled()
  return view
}

/** Types without React knowing: the value is there, no handler has run. */
export function typeInto(container: HTMLElement, selector: string, value: string) {
  const input = container.querySelector<HTMLInputElement | HTMLTextAreaElement>(selector)
  if (!input) throw new Error(`no field ${selector} in the server's HTML`)
  input.value = value
}
