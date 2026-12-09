/**
 * A strict reader for DER (ITU-T X.690): what the time-stamp token check needs of RFC 5652
 * and RFC 5280 structures, and nothing more. It accepts only definite lengths in their
 * shortest form and tags below 31, so each value has one encoding, and it never looks into
 * an element on its own: the caller opens exactly the elements its structure names, so the
 * depth of the recursion is that of the structure, not of the input.
 */

export class DerError extends Error {}

/** One element: `raw` is the whole encoding, `body` its content octets. */
export interface Der {
  /** The identifier octet: class, constructed bit and tag number. */
  readonly tag: number;
  readonly raw: Uint8Array;
  readonly body: Uint8Array;
}

export const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  null: 0x05,
  oid: 0x06,
  utf8String: 0x0c,
  sequence: 0x30,
  set: 0x31,
  utcTime: 0x17,
  generalizedTime: 0x18,
} as const;

/** The identifier octet of a context-specific element, `[number]`, constructed or not. */
export function context(number: number, constructed: boolean): number {
  return 0x80 | (constructed ? 0x20 : 0) | number;
}

/** Reads the element that starts at `offset`; returns it and the offset after it. */
export function readElement(bytes: Uint8Array, offset: number): { readonly der: Der; readonly next: number } {
  if (offset + 2 > bytes.length) throw new DerError('truncated element');
  const tag = bytes[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError('high tag numbers are not supported');
  const first = bytes[offset + 1]!;
  let length: number;
  let start = offset + 2;
  if (first < 0x80) {
    length = first;
  } else {
    const count = first & 0x7f;
    if (count === 0) throw new DerError('indefinite length is not DER');
    if (count > 4) throw new DerError('length too large');
    if (start + count > bytes.length) throw new DerError('truncated length');
    if (bytes[start] === 0) throw new DerError('length is not in its shortest form');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + bytes[start + i]!;
    if (length < 0x80) throw new DerError('length is not in its shortest form');
    start += count;
  }
  const end = start + length;
  if (end > bytes.length) throw new DerError('element runs past its container');
  return { der: { tag, raw: bytes.subarray(offset, end), body: bytes.subarray(start, end) }, next: end };
}

/** Parses `bytes` as exactly one element. */
export function parseDer(bytes: Uint8Array): Der {
  const { der, next } = readElement(bytes, 0);
  if (next !== bytes.length) throw new DerError('trailing bytes after the element');
  return der;
}

/** The elements inside a constructed element; `max` bounds how many it may hold. */
export function children(der: Der, max = 64): Der[] {
  if ((der.tag & 0x20) === 0) throw new DerError('not a constructed element');
  const out: Der[] = [];
  let offset = 0;
  while (offset < der.body.length) {
    if (out.length >= max) throw new DerError('too many elements');
    const { der: child, next } = readElement(der.body, offset);
    out.push(child);
    offset = next;
  }
  return out;
}

export function expectTag(der: Der | undefined, tag: number, what: string): Der {
  if (!der || der.tag !== tag) throw new DerError(`${what} is missing or of another type`);
  return der;
}

/** The dotted decimal form of an OBJECT IDENTIFIER. */
export function oidOf(der: Der | undefined, what: string): string {
  const { body } = expectTag(der, TAG.oid, what);
  if (body.length === 0) throw new DerError(`${what} is empty`);
  const arcs: string[] = [];
  let value = 0n;
  let started = false;
  for (const byte of body) {
    if (!started && byte === 0x80) throw new DerError(`${what} is not in its shortest form`);
    started = true;
    value = (value << 7n) | BigInt(byte & 0x7f);
    if (value > 0xffffffffffffn) throw new DerError(`${what} has too large an arc`);
    if ((byte & 0x80) === 0) {
      if (arcs.length === 0) {
        const top = value < 80n ? value / 40n : 2n;
        arcs.push(String(top), String(value - top * 40n));
      } else {
        arcs.push(String(value));
      }
      value = 0n;
      started = false;
    }
  }
  if (started) throw new DerError(`${what} is cut short`);
  return arcs.join('.');
}

/** The content octets of a non-negative INTEGER, without the leading zero octet. */
export function integerOctets(der: Der | undefined, what: string): Uint8Array {
  const { body } = expectTag(der, TAG.integer, what);
  if (body.length === 0) throw new DerError(`${what} is empty`);
  if (body.length > 1 && ((body[0] === 0 && (body[1]! & 0x80) === 0) || (body[0] === 0xff && (body[1]! & 0x80) !== 0))) {
    throw new DerError(`${what} is not in its shortest form`);
  }
  if ((body[0]! & 0x80) !== 0) throw new DerError(`${what} is negative`);
  return body[0] === 0 && body.length > 1 ? body.subarray(1) : body;
}

/** A small non-negative INTEGER as a number. */
export function smallInteger(der: Der | undefined, what: string): number {
  const octets = integerOctets(der, what);
  if (octets.length > 4) throw new DerError(`${what} is too large`);
  let value = 0;
  for (const byte of octets) value = value * 256 + byte;
  return value;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** A BOOLEAN: DER allows only 0x00 and 0xFF. */
export function booleanOf(der: Der | undefined, what: string): boolean {
  const { body } = expectTag(der, TAG.boolean, what);
  if (body.length !== 1 || (body[0] !== 0 && body[0] !== 0xff)) throw new DerError(`${what} is not a DER boolean`);
  return body[0] === 0xff;
}

/**
 * A UTCTime or GeneralizedTime in the forms RFC 5280 §4.1.2.5 allows, as epoch milliseconds
 * (fractions of a second are cut to milliseconds, which only GeneralizedTime may carry).
 */
export function timeOf(der: Der | undefined, what: string, fractions: boolean): number {
  if (!der || (der.tag !== TAG.utcTime && der.tag !== TAG.generalizedTime)) {
    throw new DerError(`${what} is missing or not a time`);
  }
  const text = Buffer.from(der.body).toString('latin1');
  const general = der.tag === TAG.generalizedTime;
  const match = general
    ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?Z$/.exec(text)
    : /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
  if (!match) throw new DerError(`${what} is not in the DER time format`);
  if (match[7] !== undefined && !fractions) throw new DerError(`${what} has a fraction of a second`);
  let year = Number(match[1]);
  if (!general) year += year >= 50 ? 1900 : 2000;
  const [month, day, hour, minute, second] = [2, 3, 4, 5, 6].map((i) => Number(match[i]));
  const millis = match[7] === undefined ? 0 : Number(match[7].padEnd(3, '0').slice(0, 3));
  const at = Date.UTC(year, month! - 1, day!, hour!, minute!, second!, millis);
  const check = new Date(at);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month! - 1 ||
    check.getUTCDate() !== day ||
    check.getUTCHours() !== hour ||
    check.getUTCMinutes() !== minute ||
    check.getUTCSeconds() !== second
  ) {
    throw new DerError(`${what} is not a real date`);
  }
  return at;
}
