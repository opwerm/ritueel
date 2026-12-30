import { describe, expect, it } from 'vitest';
import { rangesOf } from './ranges';

const ranges = (typed: string) => rangesOf(typed);
const good = (...list: string[]) => ({ ranges: list });

describe('the ranges of IP addresses that a person types (record 0024, rule 4)', () => {
  it('takes none: empty is normal', () => {
    expect(ranges('')).toEqual(good());
    expect(ranges('  , ')).toEqual(good());
  });

  it('writes each range in its one form, IPv4 first, the lowest first, none twice', () => {
    expect(ranges('192.0.2.0/24')).toEqual(good('192.0.2.0/24'));
    expect(ranges('2001:DB8:0000:0:0::/32, 198.51.100.0/24; 192.0.2.7/32 198.51.100.0/24')).toEqual(good('192.0.2.7/32', '198.51.100.0/24', '2001:db8::/32'));
    expect(ranges('2001:db8:0:0:1:0:0:1/128')).toEqual(good('2001:db8::1:0:0:1/128'));
    expect(ranges('2001:db8:0:1:1:1:1:1/128')).toEqual(good('2001:db8:0:1:1:1:1:1/128'));
    expect(ranges('::1/128 fd00::/8')).toEqual(good('::1/128', 'fd00::/8'));
    expect(ranges('::192.0.2.1/128')).toEqual(good('::c000:201/128'));
  });

  it.each([
    ['192.0.2.7', 'Type 192.0.2.7/32 for that one address.'],
    ['2001:db8::7', 'Type 2001:db8::7/128 for that one address.'],
    ['192.0.2.7/24', 'Type 192.0.2.0/24, the first address of that range.'],
    ['2001:db8::7/32', 'Type 2001:db8::/32, the first address of that range.'],
    ['0.0.0.0/0', 'Type a smaller range, like 192.0.2.0/24: /0 is every address.'],
    ['::/0', 'Type a smaller range, like 192.0.2.0/24: /0 is every address.'],
    ['::ffff:192.0.2.0/120', 'Type the IPv4 address itself, like 192.0.2.0/24.'],
    ['192.0.2.0/33', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['192.0.02.0/24', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['192.0.2/24', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['example.org', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['1::2::3/64', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['1:2:3:4:5:6:7::8/64', 'Type a range like 192.0.2.0/24: an address, a slash and a number.'],
    ['192.0.2.128/25 192.0.2.0/24', 'Type 192.0.2.0/24 alone: 192.0.2.128/25 lies inside it.'],
  ])('says what to type for %s', (typed, problem) => {
    expect(ranges(typed)).toEqual({ problem });
  });

  it('takes sixteen ranges at most', () => {
    const many = (n: number) => Array.from({ length: n }, (_, i) => `10.${i}.0.0/16`).join(' ');
    expect('ranges' in ranges(many(16))).toBe(true);
    expect(ranges(many(17))).toEqual({ problem: 'Type 16 ranges at most.' });
  });
});
