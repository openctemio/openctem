import type { CheckNotice } from './check-view'

type T = (key: string, fallback: string) => string

/** What happened, and what to do now (or that nothing is needed). */
const TEXT: Record<CheckNotice['reason'], { title: string; text: string }> = {
  person: {
    title: 'Paused by a person',
    text: 'Nothing new is asked. Finished findings are kept.',
  },
  budget: {
    title: 'Waiting: monthly AI limit used up',
    text: 'It continues by itself next month, or sooner when the platform administrator raises the limit.',
  },
  limit: {
    title: 'Stopped: the cost limit is reached',
    text: 'Raise the limit to continue, or stop and use the results so far.',
  },
  provider: {
    title: 'Waiting: the AI provider refuses requests',
    text: 'The key, the address, the model or the quota needs a correction. Administrators have been told. The work goes on by itself when requests are accepted again.',
  },
  model_away: {
    title: 'Waiting: AI model does not answer',
    text: 'Nothing to do. It continues by itself when the model answers again. No finding is lost.',
  },
  answers_fail: {
    title: 'Stopped: too many unusable answers',
    text: 'They do not count as results. Choose another model in the AI settings, then continue.',
  },
  not_allowed: {
    title: 'Stopped: AI is no longer allowed',
    text: 'An administrator turns it on in Settings > AI. Then continue.',
  },
  no_access: {
    title: 'Stopped: the person lost access',
    text: 'The AI works with the rights of the person who gave this work. An administrator can take the work over; findings the administrator may not see are left out.',
  },
  connection_changed: {
    title: 'Stopped: the AI model has changed',
    text: 'The trial says nothing about the new model, so 50 findings need a new trial.',
  },
  first_500: {
    title: 'The first 500 are done',
    text: 'Look at some of the answers before the rest is done.',
  },
  not_opened: {
    title: 'Not opened for 3 days',
    text: 'The AI works only while somebody follows it. Finished findings are kept.',
  },
  outside_hours: {
    title: 'Waiting: outside its hours',
    text: 'Nothing to do. It asks again when its hours begin.',
  },
  too_many_waiting: {
    title: 'Slower: much finished work waits',
    text: 'Conclusions get old when they wait. Review some and the AI speeds up again.',
  },
  unknown: {
    title: 'The work stands still',
    text: 'The reason is not known here. Finished findings are kept.',
  },
}

export const NOTICE_REASONS = Object.keys(TEXT) as CheckNotice['reason'][]

export function noticeText(t: T, reason: CheckNotice['reason']): { title: string; text: string } {
  const { title, text } = TEXT[reason]
  return {
    title: t(`aiWork.notice.${reason}.title`, title),
    text: t(`aiWork.notice.${reason}.text`, text),
  }
}
