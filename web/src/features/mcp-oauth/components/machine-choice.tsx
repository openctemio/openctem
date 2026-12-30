'use client'

import { ChoiceGroup } from '@/components/ui/choice-group'
import { Label } from '@/components/ui/label'
import { useTranslation } from '@/context/i18n-provider'
import { useUrlFilter } from '@/hooks/use-url-param'

export type Machine = 'here' | 'other'

const SIGN_IN_WAYS = ['paste', 'ssh', 'there', 'code'] as const
export type SignInWay = (typeof SIGN_IN_WAYS)[number]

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
          'In a virtual machine, over SSH or in a container, while your browser is here? Choose Another machine.'
        )}
      </p>
    </div>
  )
}

/**
 * How the sign-in gets back to that machine: one visible choice, kept in the
 * address of the page. `codeAllowed`: the organization lets people sign in
 * with a code.
 */
export function useSignInWay(codeAllowed: boolean): [SignInWay, (way: SignInWay) => void] {
  const [value, set] = useUrlFilter('signin', 'paste')
  const way = SIGN_IN_WAYS.find((w) => w === value && (w !== 'code' || codeAllowed))
  return [way ?? 'paste', set]
}

export function SignInWayChoice({
  value,
  onChange,
  codeAllowed,
}: {
  value: SignInWay
  onChange: (way: SignInWay) => void
  codeAllowed: boolean
}) {
  const { t } = useTranslation()
  const title = t('mcp.signIn.title', 'How do you want to sign in?')
  return (
    <div className="space-y-2">
      <Label>{title}</Label> {/* label-group-ok: heads the choice */}
      <ChoiceGroup
        label={title}
        value={value}
        onValueChange={onChange}
        options={[
          {
            value: 'paste',
            label: t('mcp.signIn.paste', 'Paste the address'),
            hint: t('mcp.signIn.pasteWhen', 'Works everywhere, with nothing to prepare.'),
          },
          {
            value: 'ssh',
            label: t('mcp.signIn.ssh', 'Through SSH'),
            hint: t('mcp.signIn.sshWhen', 'Nothing to paste. You need SSH to that machine.'),
          },
          {
            value: 'there',
            label: t('mcp.signIn.there', 'On that machine itself'),
            hint: t('mcp.signIn.thereWhen', 'For a machine with its own screen and browser.'),
          },
          ...(codeAllowed
            ? [
                {
                  value: 'code' as const,
                  label: t('mcp.signIn.code', 'With a code'),
                  hint: t(
                    'mcp.signIn.codeWhen',
                    'Only reads. Needs npm and a way to the internet.'
                  ),
                },
              ]
            : []),
        ]}
      />
    </div>
  )
}
