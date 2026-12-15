'use client'

/**
 * "Add a relay sensor" on the Feed delivery card (server RFC-142 §2.6).
 *
 * Relay sensors are added on the platform server, never from here: the
 * server reads the job signer's public key itself and hands it to the relay,
 * so a compromised API (or this console) can never choose the key a relay
 * trusts. The card only shows the host commands, as text. The console's
 * shared sensor token stays under Scanning > Platform sensors for other
 * shared sensors.
 */
import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { copyToClipboard } from '@/lib/clipboard'
import { BreakText } from '@/features/shared/components/break-text'

/** The installer kit's inventory switch (relay on the platform server). */
export const KIT_RELAY_SWITCH = 'openctem_feed_relay_sensor: true'
/** Compose: the overlay to add to COMPOSE_FILE (relay on the platform server). */
export const COMPOSE_RELAY_OVERLAY = 'docker-compose.relay-sensor.yml'
/** The installer kit's command that prints the block for another host. */
export const KIT_RELAY_COMMAND = 'sudo openctem-relay-command'
/** Compose: the same command. */
export const COMPOSE_RELAY_COMMAND = './openctem relay-command'

function CommandLine({ text, label }: { text: string; label: string }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="w-20 shrink-0 text-muted-foreground">{label}</span>
      <code className="min-w-0 flex-1 rounded bg-muted px-2 py-1.5 text-code [overflow-wrap:anywhere] select-all">
        <BreakText>{text}</BreakText>
      </code>
      <Button
        type="button"
        size="icon"
        variant="outline"
        aria-label={t('admin.feedRelay.add.copy', 'Copy the command')}
        onClick={async () => {
          if (await copyToClipboard(text)) setCopied(true)
        }}
      >
        {copied ? <Check className="size-4" /> : <Copy className="size-4" />}
      </Button>
    </div>
  )
}

export function AddRelaySensor() {
  const { t } = useTranslation()
  const kit = t('admin.feedRelay.add.kit', 'Installer kit')
  const compose = t('admin.feedRelay.add.compose', 'Compose')
  return (
    <section
      className="space-y-3"
      data-testid="feed-relay-add"
      aria-labelledby="feed-relay-add-title"
    >
      <div className="space-y-1">
        <p id="feed-relay-add-title" className="font-medium">
          {t('admin.feedRelay.add.title', 'Add a relay sensor')}
        </p>
        <p className="text-muted-foreground">
          {t(
            'admin.feedRelay.add.intro',
            'Relay sensors are added on the platform server. It gives the relay the job signer’s key itself, so this console never handles that key. A new relay sensor is used as soon as it enrolls (up to three).'
          )}
        </p>
      </div>
      <div className="space-y-1.5">
        <p className="font-medium">
          {t('admin.feedRelay.add.sameHost', 'On the platform server (recommended)')}
        </p>
        <CommandLine label={kit} text={KIT_RELAY_SWITCH} />
        <p className="text-muted-foreground">
          {t(
            'admin.feedRelay.add.sameHostKit',
            'Installer kit: set this in the inventory and run the playbook again.'
          )}
        </p>
        <CommandLine label={compose} text={COMPOSE_RELAY_OVERLAY} />
        <p className="text-muted-foreground">
          {t(
            'admin.feedRelay.add.sameHostCompose',
            'Compose: add this file to COMPOSE_FILE in .env and run ./install.sh again.'
          )}
        </p>
      </div>
      <div className="space-y-1.5">
        <p className="font-medium">{t('admin.feedRelay.add.otherHost', 'On another host')}</p>
        <p className="text-muted-foreground">
          {t(
            'admin.feedRelay.add.otherHostIntro',
            'Run one of these on the platform server. It prints one block to paste on the relay host; its token works once, for 30 minutes.'
          )}
        </p>
        <CommandLine label={kit} text={KIT_RELAY_COMMAND} />
        <CommandLine label={compose} text={COMPOSE_RELAY_COMMAND} />
      </div>
    </section>
  )
}
