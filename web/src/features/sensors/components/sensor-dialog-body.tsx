'use client'

/**
 * The body and footer of a dialog whose steps bring their own buttons (Add
 * sensor, a re-pair, an enrollment approval). The step stays one component
 * with its form; its `StepActions` show in the dialog's fixed footer, so they
 * are in sight while the content scrolls. Outside such a dialog (the activate
 * page, the empty state) they show where they are written.
 */

import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useState } from 'react'
import { createPortal } from 'react-dom'

import { DialogBody, DialogFooter } from '@/components/ui/dialog'

interface StepFooter {
  node: HTMLElement | null
  /** Called by the actions on mount; returns their unregister. */
  register: () => () => void
}

const StepFooterContext = createContext<StepFooter | null>(null)

export function SensorDialogBody({
  className,
  footer,
  children,
}: {
  className?: string
  /** The footer while the step has no buttons of its own. */
  footer?: React.ReactNode
  children: React.ReactNode
}) {
  const [node, setNode] = useState<HTMLElement | null>(null)
  const [actions, setActions] = useState(0)
  const register = useCallback(() => {
    setActions((n) => n + 1)
    return () => setActions((n) => n - 1)
  }, [])
  const value = useMemo(() => ({ node, register }), [node, register])
  return (
    <StepFooterContext.Provider value={value}>
      <DialogBody className={className}>{children}</DialogBody>
      {actions > 0 ? (
        <DialogFooter key="step" ref={setNode} />
      ) : (
        footer && <DialogFooter key="own">{footer}</DialogFooter>
      )}
    </StepFooterContext.Provider>
  )
}

/** A step's buttons: secondary first, primary last. A submit button names its form. */
export function StepActions({ children }: { children: React.ReactNode }) {
  const footer = useContext(StepFooterContext)
  const register = footer?.register
  useLayoutEffect(() => register?.(), [register])
  if (!footer) return <div className="flex flex-wrap justify-end gap-2">{children}</div>
  return footer.node ? createPortal(children, footer.node) : null
}
