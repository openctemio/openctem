import type { CheckNotice } from './check-view'

type T = (key: string, fallback: string) => string

/** What happened, and what to do now (or that nothing is needed). */
const TEXT: Record<CheckNotice['reason'], { title: string; text: string }> = {
  person: {
    title: 'Paused by a person',
    text: 'Nothing new is asked. Finished findings are kept.',
  },
  budget: {
    title: 'Waiting: the AI limit of this month is used up',
    text: 'It continues by itself next month, or sooner when the platform administrator raises the limit.',
  },
  limit: {
    title: 'Stopped: the cost limit is reached',
    text: 'Raise the limit to continue, or stop and use the results so far.',
  },
  provider: {
    title: 'Stopped: the AI model refused the key, the address or the quota',
    text: 'Administrators have been told. Correct the AI connection, then continue. Finished findings are not asked again.',
  },
  model_away: {
    title: 'Waiting: the AI model does not answer',
    text: 'Nothing to do. It continues by itself when the model answers again. No finding is lost.',
  },
  answers_fail: {
    title: 'Stopped: too many answers could not be used',
    text: 'They do not count as results. Test the AI connection, then continue to ask them again.',
  },
  not_allowed: {
    title: 'Stopped: AI is turned off or not allowed any more',
    text: 'An administrator turns it on in Settings > AI. Then continue.',
  },
  no_access: {
    title: 'Stopped: the person who gave this work may no longer do it',
    text: 'The AI works with the rights of that person. An administrator can take the work over; findings the administrator may not see are left out.',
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
    title: 'Nobody has opened this check for 3 days',
    text: 'The AI works only while somebody follows it. Finished findings are kept.',
  },
  too_many_waiting: {
    title: 'The AI is slowing down: much finished work waits for people',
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
