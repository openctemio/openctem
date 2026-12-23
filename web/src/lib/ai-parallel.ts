/** "Requests at the same time" of an AI model connection (Settings > AI, console). */
export const MAX_AI_PARALLEL = 100

/** 0 is "not chosen": the field is empty and shows the default. */
export const parallelText = (n: number | undefined) => (n ? String(n) : '')

/** Empty (the default) or a whole number from 1 to the maximum. */
export const validParallel = (v: string) => {
  const n = Number(v.trim())
  return v.trim() === '' || (Number.isInteger(n) && n >= 1 && n <= MAX_AI_PARALLEL)
}
