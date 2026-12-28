'use client'

import { use, useEffect, useId, useLayoutEffect, useRef } from 'react'

import { SettingsSaveBarView, type SettingsSaveBarProps } from './settings-save-bar-view'
import { SaveScopeContext } from './settings-save-scope'

export type { SettingsSaveBarProps }

/**
 * The one save model of a settings form: a bar pinned to the bottom of the
 * settings column (a full-width bottom bar below 768px), shown only while
 * there are unsaved changes, with what changed, Discard and Save. Ctrl/⌘+S
 * saves. Leaving the page with unsaved changes asks first: the browser's
 * prompt on reload or close, and a dialog on in-app links.
 *
 * A setting that applies the moment it is switched (no form) does not use the
 * bar: it confirms when it loosens protection and says that it applies at once.
 *
 * A page with several sections, or with tabs, stands in a `SettingsSaveScope`:
 * the sections' bars then become one.
 */
export function SettingsSaveBar(props: SettingsSaveBarProps) {
  const scope = use(SaveScopeContext)
  return scope ? <ScopedSection {...props} /> : <SettingsSaveBarView {...props} />
}

/** A section inside a `SettingsSaveScope`: reports to the page's one bar. */
function ScopedSection(props: SettingsSaveBarProps) {
  const scope = use(SaveScopeContext)!
  const id = useId()
  const at = useRef<HTMLSpanElement>(null)
  const latest = useRef(props)
  useLayoutEffect(() => {
    latest.current = props
  })

  const { dirty, saving = false, saveDisabled = false, label, error } = props
  const changes = (props.changes ?? (props.summary ? [props.summary] : [])).join('\n')
  useEffect(() => {
    scope.report(
      id,
      { dirty, saving, saveDisabled, label, changes, error },
      {
        save: async () => (await latest.current.onSave?.()) === true,
        discard: () => latest.current.onDiscard(),
        check: () => latest.current.check?.() ?? true,
        at,
      }
    )
  }, [scope, id, dirty, saving, saveDisabled, label, changes, error])
  useEffect(() => () => scope.leave(id), [scope, id])

  return <span ref={at} hidden />
}
