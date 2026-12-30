// The ranges of IP addresses that a person lists for an intermediate (record 0024, rule 4). The wanted file and the
// certificate have one written form (pki.CheckIPRanges): the first address and a length, IPv6 as RFC 5952 writes it, IPv4
// before IPv6, the lowest first, none inside another. The page writes that form, so a person may type in another order or in
// capitals. What it cannot write gets one sentence that says what to type.

export const MAX_RANGES = 16;

interface Range {
  bytes: number[];
  bits: number;
}

const FORM = 'Type a range like 192.0.2.0/24: an address, a slash and a number.';

function ipv4(text: string): number[] | undefined {
  const parts = text.split('.');
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) return undefined;
  return parts.map(Number);
}

function ipv6(text: string): number[] | undefined {
  // An IPv4 address may stand at the end for the last two groups.
  let tail: number[] = [];
  let head = text;
  const dotted = /^(.*:)([^:]*\.[^:]*)$/.exec(text);
  if (dotted) {
    const four = ipv4(dotted[2] ?? '');
    if (!four) return undefined;
    tail = four;
    head = (dotted[1] ?? '').replace(/([^:]):$/, '$1');
  }
  const halves = head.split('::');
  if (halves.length > 2) return undefined;
  const [left = [], right = []] = halves.map((half) => (half ? half.split(':') : []));
  if (![...left, ...right].every((group) => /^[0-9a-f]{1,4}$/i.test(group))) return undefined;
  const missing = 8 - tail.length / 2 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const groups = [...left, ...Array<string>(Math.max(missing, 0)).fill('0'), ...right].map((group) => parseInt(group, 16));
  return [...groups.flatMap((group) => [group >> 8, group & 255]), ...tail];
}

/** The text of an address: IPv6 with the longest run of zero groups, two or more, written as "::" (RFC 5952). */
function written(bytes: number[]): string {
  if (bytes.length === 4) return bytes.join('.');
  const groups = Array.from({ length: 8 }, (_, i) => (((bytes[2 * i] ?? 0) << 8) | (bytes[2 * i + 1] ?? 0)).toString(16));
  let at = -1;
  let length = 1;
  for (let i = 0; i < 8; i++) {
    let end = i;
    while (groups[end] === '0') end++;
    if (end - i > length) [at, length] = [i, end - i];
  }
  return at < 0 ? groups.join(':') : `${groups.slice(0, at).join(':')}::${groups.slice(at + length).join(':')}`;
}

const text = ({ bytes, bits }: Range) => `${written(bytes)}/${bits}`;

/** The address with every bit after the first `bits` set to zero. */
const masked = (bytes: number[], bits: number) => bytes.map((byte, i) => byte & (255 << Math.min(8, Math.max(0, 8 * (i + 1) - bits))) & 255);

const same = (a: number[], b: number[]) => a.length === b.length && a.every((byte, i) => byte === b[i]);

function read(typed: string): Range | string {
  const [address = '', length, ...more] = typed.split('/');
  const bytes = address.includes(':') ? ipv6(address) : ipv4(address);
  if (!bytes || more.length) return FORM;
  if (bytes.length === 16 && same(bytes.slice(0, 12), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255])) return 'Type the IPv4 address itself, like 192.0.2.0/24.';
  const all = 8 * bytes.length;
  if (length === undefined) return `Type ${text({ bytes, bits: all })} for that one address.`;
  const bits = Number(length);
  if (!/^\d{1,3}$/.test(length) || bits > all) return FORM;
  if (bits === 0) return 'Type a smaller range, like 192.0.2.0/24: /0 is every address.';
  const first = masked(bytes, bits);
  if (!same(first, bytes)) return `Type ${text({ bytes: first, bits })}, the first address of that range.`;
  return { bytes, bits };
}

const holds = (wide: Range, narrow: Range) => wide.bytes.length === narrow.bytes.length && wide.bits <= narrow.bits && same(masked(narrow.bytes, wide.bits), wide.bytes);

/** IPv4 before IPv6, then the lowest address first, then the wider range first. */
function order(a: Range, b: Range): number {
  if (a.bytes.length !== b.bytes.length) return a.bytes.length - b.bytes.length;
  const i = a.bytes.findIndex((byte, at) => byte !== b.bytes[at]);
  return i < 0 ? a.bits - b.bits : (a.bytes[i] ?? 0) - (b.bytes[i] ?? 0);
}

/** What was typed, as the ranges in their one form, or the sentence that says what to type. Empty is no range, and normal. */
export function rangesOf(typed: string): { ranges: string[] } | { problem: string } {
  const found: Range[] = [];
  for (const one of typed.split(/[\s,;]+/).filter(Boolean)) {
    const range = read(one);
    if (typeof range === 'string') return { problem: range };
    found.push(range);
  }
  const sorted = found.sort(order).filter((range, i, all) => i === 0 || order(range, all[i - 1] as Range) !== 0);
  // Ranges overlap only when one holds the other, and in this order the one that holds comes first.
  for (const [i, range] of sorted.entries()) {
    const wider = sorted.slice(0, i).find((before) => holds(before, range));
    if (wider) return { problem: `Type ${text(wider)} alone: ${text(range)} lies inside it.` };
  }
  if (sorted.length > MAX_RANGES) return { problem: `Type ${MAX_RANGES} ranges at most.` };
  return { ranges: sorted.map(text) };
}
