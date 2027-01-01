import { describe, expect, it } from 'vitest'

import { isSecretId, parseReply } from '../parse-reply'

const DIR = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const CID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const GOOGLE = '123456789012-abc123def.apps.googleusercontent.com'
const SECRET = 'Qx8~aaaaBBBB.cccc-DDDD_eeee'

const ms = (text: string) => parseReply(text, 'entra_id')
const full = { kind: 'fill', directoryId: DIR, clientId: CID, expiresOn: '2027-06-28' }

describe('parseReply', () => {
  it('reads labelled lines in any order', () => {
    expect(
      ms(
        `Secret expires (YYYY-MM-DD): 2027-06-28\nApplication (client) ID: ${CID}\nDirectory (tenant) ID: ${DIR}`
      )
    ).toMatchObject({ ...full, containsSecret: false })
  })

  it.each([
    [
      'value on the next line',
      `Directory (tenant) ID\n${DIR}\nApplication (client) ID\n${CID}\nNgày hết hạn\n2027-06-28`,
    ],
    [
      'Vietnamese labels',
      `Mã thư mục (Tenant ID): ${DIR}\nMã ứng dụng (Client ID): ${CID}\nNgày hết hạn: 2027-06-28`,
    ],
    ['short labels', `Tenant ID: ${DIR}\nClient ID: ${CID}\nSecret expires: 2027-06-28`],
    [
      'Outlook quote',
      `> Directory (tenant) ID:\u00a0${DIR}\r\n> Application (client) ID:\u00a0${CID}\r\n> Secret expires (YYYY-MM-DD): 2027-06-28`,
    ],
    [
      'Teams bold and zero-width',
      `**Directory (tenant) ID:** ${DIR}\u200b\n**Application (client) ID:** \u200b${CID}\n**Secret expires (YYYY-MM-DD):** 2027-06-28`,
    ],
    [
      'Zalo unusual hyphens',
      `Directory (tenant) ID: ${DIR.replace(/-/g, '\u2011')}\nApplication (client) ID: ${CID.replace(/-/g, '\u2013')}\nSecret expires: 2027\u201106\u201128`,
    ],
    [
      'portal table copy',
      `Directory (tenant) ID\t${DIR}\nApplication (client) ID : ${CID}\nSecret expires: 2027-06-28`,
    ],
  ])('%s', (_name, text) => {
    expect(ms(text)).toMatchObject(full)
  })

  it('ignores our own message quoted under the reply', () => {
    const text = `Directory (tenant) ID: ${DIR}\nApplication (client) ID: ${CID}\nSecret expires: 2027-06-28\n\n> Then send back these three lines:\n> Directory (tenant) ID:\n> Application (client) ID:\n> Secret expires (YYYY-MM-DD):\n> Copy the Value column at once.`
    expect(ms(text)).toMatchObject({ ...full, containsSecret: false })
  })

  it('leaves one value without a label to the field it was pasted in, trimmed', () => {
    expect(ms(`  ${CID}\n`)).toEqual({ kind: 'value', value: CID })
  })

  it('does not take a date written another way', () => {
    expect(ms(`Client ID: ${CID}\nSecret expires: 28/06/2027`)).not.toHaveProperty('expiresOn')
  })

  it.each([
    ['two ids without labels', `${DIR}\n${CID}`],
    ['two values for one label', `Client ID: ${CID}\nClient ID: ${DIR}`],
  ])('says it is not clear: %s', (_name, text) => {
    expect(ms(text)).toEqual({ kind: 'problem', problem: 'ambiguous', containsSecret: false })
  })

  it('says both ids are the same', () => {
    expect(ms(`Directory (tenant) ID: ${CID}\nClient ID: ${CID}`)).toEqual({
      kind: 'problem',
      problem: 'same',
      containsSecret: false,
    })
  })

  it.each([
    `Value: ${SECRET}`,
    `Client secret: ${SECRET}`,
    `Client secret\n${SECRET}`,
    `Mã bí mật (Client secret): ${SECRET}`,
  ])('never returns a secret that the reply holds: %s', (line) => {
    const got = ms(`Directory (tenant) ID: ${DIR}\nClient ID: ${CID}\n${line}`)
    expect(got).toMatchObject({ directoryId: DIR, clientId: CID, containsSecret: true })
    expect(JSON.stringify(got)).not.toContain(SECRET)
  })

  it('does not put a lone labelled secret into an id field', () => {
    const got = ms(`Value: ${SECRET}`)
    expect(got).toEqual({ kind: 'fill', containsSecret: true })
  })

  it('reads a Google client id', () => {
    expect(parseReply(`Client ID: ${GOOGLE}`, 'google_workspace')).toEqual({
      kind: 'fill',
      clientId: GOOGLE,
      containsSecret: false,
    })
  })

  it('tells a Secret ID from a secret', () => {
    expect(isSecretId(` ${DIR} `)).toBe(true)
    expect(isSecretId(SECRET)).toBe(false)
  })
})
