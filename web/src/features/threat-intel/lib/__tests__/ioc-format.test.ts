import { describe, it, expect } from 'vitest'
import { iocFormatProblem } from '../ioc-format'

describe('iocFormatProblem', () => {
  it('accepts values that fit their type', () => {
    expect(iocFormatProblem('ip', '198.51.100.77')).toBeNull()
    expect(iocFormatProblem('ip', '2001:db8::1')).toBeNull()
    expect(iocFormatProblem('domain', 'bad.example.com')).toBeNull()
    expect(iocFormatProblem('url', 'https://bad.example.com/x')).toBeNull()
    expect(iocFormatProblem('file_hash', 'd41d8cd98f00b204e9800998ecf8427e')).toBeNull()
    expect(iocFormatProblem('process_name', 'C:\\Windows\\x.exe')).toBeNull()
  })
  it('names the problem for a value that does not', () => {
    expect(iocFormatProblem('ip', '999.1.1.1')).toBe('threatIntel.iocs.create.badIp')
    expect(iocFormatProblem('ip', 'not an ip')).toBe('threatIntel.iocs.create.badIp')
    expect(iocFormatProblem('domain', 'no_dots')).toBe('threatIntel.iocs.create.badDomain')
    expect(iocFormatProblem('url', 'example.com/x')).toBe('threatIntel.iocs.create.badUrl')
    expect(iocFormatProblem('file_hash', 'abc')).toBe('threatIntel.iocs.create.badHash')
  })
  it('leaves an empty value to the required check', () => {
    expect(iocFormatProblem('ip', '  ')).toBeNull()
  })
})
