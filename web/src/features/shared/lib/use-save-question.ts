import { useCallback, useState } from 'react'

type Save = () => Promise<boolean>

/**
 * For a section whose save may ask first (a change that loosens protection).
 * `ask(save)` opens the question and gives the outcome a SettingsSaveScope
 * waits for: false when the person says No, else what `save` says. Spread
 * `dialog` on the ConfirmDialog, which stays open while the save runs.
 */
export function useSaveQuestion() {
  const [asked, setAsked] = useState<{ save: Save; answer: (saved: boolean) => void } | null>(null)
  const ask = useCallback(
    (save: Save) => new Promise<boolean>((answer) => setAsked({ save, answer })),
    []
  )
  const finish = (saved: boolean) => {
    setAsked(null)
    asked?.answer(saved)
  }
  return {
    ask,
    dialog: {
      open: asked !== null,
      onOpenChange: (open: boolean) => {
        if (!open) finish(false)
      },
      handleConfirm: async () => {
        if (asked) finish(await asked.save())
      },
    },
  }
}
