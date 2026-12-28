/** Sources whose findings carry uploaded files. */
const UPLOAD_SOURCES = ['pentest', 'bug_bounty', 'red_team', 'manual']

export function isUploadSource(source: string | undefined): boolean {
  return UPLOAD_SOURCES.includes(source || '')
}
