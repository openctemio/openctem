'use client'

/** The cells of the IP addresses tab (see lib/ip-columns). Every value is text, never HTML. */

import { useTranslation } from '@/context/i18n-provider'
import { toDisplayText } from '@/lib/untrusted-text'
import { ChipLine } from '../service-cells/chip-line'
import { formatPort, networkFilter, shownWithMore } from '../../lib/ip-columns'
import type { Asset } from '../../types/asset.types'

// A fact chip (data-slot for the layout checks), capped with an ellipsis.
const CHIP =
  'inline-flex h-[22px] max-w-40 items-center whitespace-nowrap rounded border bg-muted/40 px-1.5 text-xs'

/** The network of an address; a click filters the list to that network. */
export function NetworkCell({
  ip,
  onFilter,
}: {
  ip: Asset['ip']
  onFilter?: (network: string) => void
}) {
  const { t } = useTranslation()
  const network = networkFilter(ip?.network)
  if (!network) return <span className="text-muted-foreground">—</span>
  const label = toDisplayText(network, 64)
  if (!onFilter) {
    return (
      <span className="font-mono text-xs" dir="ltr">
        {label}
      </span>
    )
  }
  return (
    <button
      type="button"
      data-testid="ip-network-cell"
      className="rounded font-mono text-xs underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      dir="ltr"
      title={t('assets.ip.filterNetwork', 'Show only {network}', { network: label })}
      onClick={(e) => {
        e.stopPropagation()
        onFilter(network)
      }}
    >
      {label}
    </button>
  )
}

/** The names that resolve to an address, on one line: as many as fit, then "+N". */
export function NamesCell({ ip }: { ip: Asset['ip'] }) {
  const { t } = useTranslation()
  if (!ip || ip.names.length === 0) return <span className="text-muted-foreground">—</span>
  const { more } = shownWithMore(ip.names, ip.namesTotal, ip.names.length)
  return (
    <ChipLine
      data-testid="ip-names-cell"
      label={t('assets.ip.names', 'Names')}
      extra={more}
      items={ip.names.map((n) => ({
        key: n,
        text: toDisplayText(n, 253),
        node: (
          <span className={CHIP} title={toDisplayText(n, 253)}>
            <span className="min-w-0 truncate">{toDisplayText(n, 48)}</span>
          </span>
        ),
      }))}
    />
  )
}

/** The open ports of an address (`443/tcp https`) on one line: as many as fit, then "+N". */
export function PortsCell({ ip }: { ip: Asset['ip'] }) {
  const { t } = useTranslation()
  if (!ip || ip.ports.length === 0) return <span className="text-muted-foreground">—</span>
  const { more } = shownWithMore(ip.ports, ip.portsTotal, ip.ports.length)
  return (
    <ChipLine
      data-testid="ip-ports-cell"
      label={t('assets.ip.ports', 'Open ports')}
      extra={more}
      items={ip.ports.map((p) => {
        const text = toDisplayText(formatPort(p), 48)
        return {
          key: `${p.port}/${p.transport ?? ''}`,
          text,
          node: (
            <span className={`${CHIP} font-mono`} dir="ltr" title={text}>
              <span className="min-w-0 truncate">{text}</span>
            </span>
          ),
        }
      })}
    />
  )
}
