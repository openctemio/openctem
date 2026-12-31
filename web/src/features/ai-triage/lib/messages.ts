/**
 * Translated texts for AI triage states (API docs: architecture/ai-triage.md).
 *
 * The API never sends raw error text: a failed triage carries a failure code
 * (`error_code`), a refused request an error code (`AI_DISABLED`, ...), and
 * a reason in the config. Each maps to one translated message here.
 */
import { toDisplayText } from '@/lib/untrusted-text'

type T = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/** Failure codes of a failed triage and their English text. */
const FAILURES: Record<string, string> = {
  internal_error: 'Something went wrong on our side. Try again later.',
  ai_policy_restricted:
    'Your organization’s AI data policy keeps this finding away from AI (pentest campaign above the TLP limit for AI, or AI turned off for the campaign).',
  ai_disabled: 'AI triage was turned off for this organization.',
  provider_not_configured: 'The AI provider is not set up correctly. Contact your administrator.',
  provider_rate_limited: 'The AI service is busy. Try again in a few minutes.',
  provider_auth_failed: 'The AI provider refused the key. Contact your administrator.',
  provider_quota_exceeded: 'The AI provider’s quota is used up. Contact your administrator.',
  provider_timeout: 'The AI service took too long to answer. Try again.',
  provider_unavailable: 'The AI service is unavailable. Try again later.',
  content_blocked: 'The AI provider’s content filter blocked this finding.',
  input_too_large: 'This finding is too large for AI analysis.',
  invalid_response: 'The AI returned an answer that could not be read. Try again.',
  answer_incomplete:
    'The AI’s answer was incomplete, so nothing was kept. Try again, or use another model.',
  model_unfit:
    'The model {model} often leaves out parts of its answers or writes what cannot be read. It is not suited for this work: an administrator has to choose another model.',
  empty_response: 'The AI returned an empty answer. Try again.',
  budget_exhausted: 'This organization used its monthly AI allowance.',
  own_limit_reached:
    'Your organization’s own monthly AI limit is used up. It can be changed in Settings > AI.',
  budget_unavailable: 'The AI allowance could not be checked. Try again later.',
  token_limit_exceeded: 'This organization used its monthly AI allowance.',
  enqueue_failed: 'The analysis could not be queued. Try again.',
  stuck_timeout: 'The analysis did not finish in time. Try again.',
  finding_not_available: 'The finding is no longer available.',
  ai_use_case_off: 'The triage use case was turned off for this organization.',
  nothing_to_send:
    'Nothing in this finding may be sent to AI under the triage use case’s data setting.',
  waited_too_long: 'The AI model had no free place for a day. Try again.',
  access_denied:
    'The key of the AI connection may not use this model, or a rule of the gateway blocked the request. Contact your administrator.',
  wrong_address:
    'Nothing answers at the address of the AI connection in the format chosen. Contact your administrator.',
  not_an_ai_answer:
    'Something answered that is not an AI model, for example a sign-in page. Contact your administrator.',
  certificate:
    'The certificate of the AI connection’s address is not trusted. Contact your administrator.',
  request_not_supported:
    'The AI server does not take this kind of request. Contact your administrator.',
  requester_gone: 'Nobody who asked for this can still change the finding, so it was not analyzed.',
  canceled: 'The request was canceled.',
  joined_other_run: 'Another analysis of this finding answered this request.',
  ai_agent_on_it:
    'An AI agent is checking this finding now. The finding shows which one and who gave it.',
  answer_cut:
    'The AI’s answer was cut off before it was complete, so nothing was kept. Try again, or use another model.',
  model_not_available:
    'The AI provider does not have the model {model}, or the key may not use it. An owner or administrator chooses another one in Settings > AI.',
  platform_model_not_available:
    'The AI provider does not have the model {model}, or the key may not use it. A platform administrator chooses another one in the console.',
}

/**
 * The translated message of a failure code (unknown codes read as generic);
 * `model` is the model that was asked.
 */
export function triageFailureMessage(t: T, code: string | undefined, model?: string): string {
  const key = code && code in FAILURES ? code : 'internal_error'
  return t(`findings.aiTriage.failure.${key}`, FAILURES[key], {
    model: toDisplayText(model ?? '', 128) || '?',
  })
}

/** Request error codes the API answers when AI triage cannot start. */
const REQUEST_ERRORS: Record<string, string> = {
  AI_DISABLED:
    'AI triage is turned off for this organization. An organization administrator turns it on in Settings > AI.',
  AI_PLATFORM_NOT_CONFIGURED:
    'AI is not set up on this installation. A platform administrator sets up the AI provider in the console.',
  AI_OWN_PROVIDER_NOT_ALLOWED:
    'The platform does not allow organizations to use their own AI provider. An organization administrator switches the AI source to the platform in Settings > AI.',
  AI_ACCESS_REQUIRED:
    'You are no longer on the list of people who can use AI. Ask an administrator of your organization.',
  AI_POLICY_RESTRICTED: FAILURES.ai_policy_restricted,
  AI_USE_CASE_OFF:
    'AI triage is turned off for this organization. An owner or administrator turns it on in Settings > AI > Use cases.',
  CONFLICT: 'An analysis is already running for this finding.',
  AI_QUEUE_FULL_PERSON:
    'You already have as many requests waiting as one person may have. Wait for some of them, then try again.',
  AI_QUEUE_FULL_ORG:
    'Your organization already has as many requests waiting as it may have. Try again later.',
  AI_AGENT_ON_IT: FAILURES.ai_agent_on_it,
  AI_REPEAT_LIMIT:
    'The AI was asked again about this finding three times today, and nothing has changed. The last answer still holds.',
  RATE_LIMIT_EXCEEDED: 'Too many AI triage requests. Wait a minute and try again.',
}

/** The translated message of a refused triage request, or undefined. */
export function triageRequestErrorMessage(t: T, code: string | undefined): string | undefined {
  if (!code || !(code in REQUEST_ERRORS)) return undefined
  return t(`findings.aiTriage.requestError.${code}`, REQUEST_ERRORS[code])
}

const NOT_FILED: Record<string, string> = {
  requester_rights: 'No request was sent: the person who asked can no longer change this finding.',
  rights_not_checked:
    'No request was sent: the rights of the person who asked could not be checked.',
  pentest: 'No request was sent: a pentest finding is decided in its campaign.',
  no_evidence: 'No request was sent: the AI found no evidence for a false positive.',
  no_answer: 'No request was sent: the AI could not check the evidence.',
  ai_off: 'No request was sent: AI triage was turned off while the AI answered.',
  paused: 'No request was sent: AI was paused by an administrator.',
  switches_not_checked: 'No request was sent: the AI settings could not be checked.',
}

/** Why a verdict stayed a suggestion; '' when there is nothing to say. */
export function notFiledMessage(
  t: (key: string, fallback: string) => string,
  reason: string | undefined
): string {
  const text = reason && Object.hasOwn(NOT_FILED, reason) ? NOT_FILED[reason] : ''
  return text && t(`findings.aiTriage.notFiled.${reason}`, text)
}

const LOWER_SEVERITY: Record<string, string> = {
  known_exploited:
    'The AI proposes a lower severity, but the vulnerability is known to be exploited. A person decides.',
  internet_reachable:
    'The AI proposes a lower severity, but the finding can be reached from the internet. A person decides.',
  both: 'The AI proposes a lower severity, but the vulnerability is known to be exploited and the finding can be reached from the internet. A person decides.',
}

/** Why a proposed lower severity waits for a person; '' when there is nothing to say. */
export function lowerSeverityMessage(
  t: (key: string, fallback: string) => string,
  why: string[] | undefined
): string {
  const known = (why ?? []).filter((w) => w === 'known_exploited' || w === 'internet_reachable')
  if (known.length === 0) return ''
  const key = known.length > 1 ? 'both' : known[0]
  return t(`findings.aiTriage.lowerSeverity.${key}`, LOWER_SEVERITY[key])
}
