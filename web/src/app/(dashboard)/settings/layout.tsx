import type { ReactNode } from 'react'
import { SettingsMenuButton } from '@/components/layout/settings-menu-button'

/** Every settings page: where the settings menu is out of sight, a button that names it. */
export default function SettingsLayout({ children }: { children: ReactNode }) {
  return (
    <>
      <SettingsMenuButton />
      {children}
    </>
  )
}
