/** Whether a list answered, or failed, without its status counts. */
export function countsUnknown(read: {
  data?: { status_counts?: Record<string, number> }
  error?: unknown
}): boolean {
  return !read.data?.status_counts && !!(read.data || read.error)
}
