'use client'

import { ChoiceGroup } from '@/components/ui/choice-group'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlFilter } from '@/hooks/use-url-param'

export type Machine = 'here' | 'other'

/** Where the application runs, kept in the address of the page. */
export function useMachine(): [Machine, (machine: Machine) => void] {
  const [value, set] = useUrlFilter('machine', 'here')
  return [value === 'other' ? 'other' : 'here', set]
}

/**
 * The one question that decides how a sign-in gets back: does the application
 * run on the computer with the browser, or somewhere else?
 */
export function MachineChoice({
  name,
  value,
  onChange,
}: {
  /** The application as people call it. */
  name: string
  value: Machine
  onChange: (machine: Machine) => void
}) {
  const { t } = useTranslation()
  const title = t('mcp.machine.title', 'Where does {name} run?', { name })
  return (
    <div className="space-y-2">
      <Label>{title}</Label> {/* label-group-ok: heads the choice */}
      <ChoiceGroup
        label={title}
        value={value}
        onValueChange={onChange}
        className="sm:max-w-md"
        options={[
          { value: 'here', label: t('mcp.machine.here', 'This computer') },
          { value: 'other', label: t('mcp.machine.other', 'Another machine') },
        ]}
      />
      <p className="text-muted-foreground text-xs">
        {t(
          'mcp.machine.hint',
          'Another machine is a virtual machine, one you reach over SSH, or a container.'
        )}
      </p>
    </div>
  )
}
