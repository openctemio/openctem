import { useCallback, useState } from 'react'

const KEY = 'assistant-window'

const read = () => {
  try {
    return localStorage.getItem(KEY) === 'large'
  } catch {
    return false // storage is blocked: the normal size
  }
}

/** Whether the person made the window larger, remembered on this device. */
export function useLargeWindow(): [boolean, () => void] {
  const [large, setLarge] = useState(read)
  const toggle = useCallback(() => {
    const next = !large
    setLarge(next)
    try {
      if (next) localStorage.setItem(KEY, 'large')
      else localStorage.removeItem(KEY)
    } catch {
      // Blocked: it lasts until the page is reloaded.
    }
  }, [large])
  return [large, toggle]
}
