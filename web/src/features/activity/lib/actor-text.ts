import type { TranslateVars } from '@/lib/i18n'
import { viaSentence } from '@/features/shared/lib/via'
import type { ActivityActor } from '../types'

/** The actor in plain words: a person's name, with the AI that did it for them. */
export function actorText(
  t: (key: string, fallback?: string, vars?: TranslateVars) => string,
  actor: ActivityActor
): string {
  return actor.via ? viaSentence(t, actor.name, actor.via) : actor.name
}
