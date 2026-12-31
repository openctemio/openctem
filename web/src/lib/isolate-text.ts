/** Characters that change the direction of the text around them. */
const DIRECTION_CONTROLS = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g

/**
 * Text somebody else chose, for the middle of a sentence: it stands between
 * isolates (U+2068, U+2069) and holds no direction control of its own, so it
 * cannot reorder the words around it.
 */
export function isolateText(text: string): string {
  return `\u2068${text.replace(DIRECTION_CONTROLS, '')}\u2069`
}
