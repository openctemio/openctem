import { failedReadChecks } from '../helpers/failed-reads'

/**
 * A read that failed is never told as "nothing here"
 * (server/docs/specs/read-error-is-not-empty.md): with every read answering
 * 500, no page and no tab shows an empty state, a tick or a 0. The routes come
 * from the app directory, so a new page is covered the day it is added. The
 * pages are shared out over the files of this name (helpers/failed-reads.ts).
 */
failedReadChecks(__filename, { tag: ['@shell'] })
