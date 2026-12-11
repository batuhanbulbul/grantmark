/** Security headers for every response, and a per-address rate limit for public endpoints. */

import { isIPv4, isIPv6 } from 'node:net';
import type { Context, MiddlewareHandler } from 'hono';
import { apiError } from './http';

/** The web app loads only its own scripts and styles; wallet icons are data: URLs. */
const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' blob: data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

export const securityHeaders: MiddlewareHandler = async (c, next) => {
  await next();
  c.header('content-security-policy', CONTENT_SECURITY_POLICY);
  c.header('x-content-type-options', 'nosniff');
  c.header('referrer-policy', 'no-referrer');
  c.header('x-frame-options', 'DENY');
};

/**
 * The client address: the socket, or behind a trusted proxy the last X-Forwarded-For entry, which
 * the proxy appended. Earlier entries come from the client and can be anything.
 */
function clientAddress(c: Context, trustProxy: boolean): string {
  if (trustProxy) {
    const forwarded = c.req.header('x-forwarded-for')?.split(',').at(-1)?.trim();
    if (forwarded) return clientNetwork(forwarded);
  }
  const incoming = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming;
  return clientNetwork(incoming?.socket?.remoteAddress ?? 'unknown');
}

/**
 * What a limit counts an address as: an IPv6 address as its /64, the network one customer
 * usually gets whole, since a client could otherwise take a new address for every request. An
 * IPv4 address written as IPv6 (`::ffff:192.0.2.1`) is the IPv4 address. A port that a proxy
 * wrote after the address (`192.0.2.1:50000`, `[2001:db8::1]:50000`) is not part of it.
 */
export function clientNetwork(address: string): string {
  const plain = address
    .replace(/^\[(.*)\](:\d+)?$/, '$1')
    .replace(/^([\d.]+):\d+$/, '$1')
    .replace(/%.*$/, ''); // a zone
  if (isIPv4(plain)) return plain;
  if (!isIPv6(plain)) return address;
  // An ending in dotted IPv4 form stands for two groups.
  const hex = plain.replace(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/, (_, a, b, c, d) =>
    [(Number(a) << 8) | Number(b), (Number(c) << 8) | Number(d)].map((group) => group.toString(16)).join(':'),
  );
  const [before = [], after] = hex.split('::').map((part) => (part === '' ? [] : part.split(':').map((group) => Number.parseInt(group, 16))));
  const groups = after === undefined ? before : [...before, ...Array<number>(8 - before.length - after.length).fill(0), ...after];
  if (groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff) {
    return groups.slice(6).flatMap((group) => [group >> 8, group & 0xff]).join('.');
  }
  return `${groups.slice(0, 4).map((group) => group.toString(16)).join(':')}::/64`;
}

/** Keys one budget remembers. Past it the oldest window is forgotten, so memory stays bounded. */
export const MAX_WINDOWS = 100_000;

/**
 * A fixed one-minute window per key. `hit` counts one request, or `weight` units of it, and
 * returns the seconds to wait when it does not fit in what is left of the limit, or undefined.
 * A refused request is not counted, so a heavy one does not use up room a lighter one fits in.
 */
export function minuteBudget(perMinute: number, now: () => Date): { hit(key: string, weight?: number): number | undefined } {
  // In the order the windows started, which is the order they end in.
  const windows = new Map<string, { start: number; count: number }>();
  const ended = (window: { start: number }, time: number) => time - window.start >= 60_000;
  return {
    hit(key, weight = 1) {
      const time = now().getTime();
      let window = windows.get(key);
      if (window === undefined || ended(window, time)) {
        windows.delete(key);
        // Each window is forgotten once, so a request costs the same however many keys there are.
        for (const [k, w] of windows) {
          if (windows.size < MAX_WINDOWS && !ended(w, time)) break;
          windows.delete(k);
        }
        window = { start: time, count: 0 };
        windows.set(key, window);
      }
      if (window.count + weight > perMinute) return Math.max(1, Math.ceil((window.start + 60_000 - time) / 1000));
      window.count += weight;
      return undefined;
    },
  };
}

/** The 429 answer, with the seconds to wait. */
export const tooManyRequests = (c: Context, retryAfter: number) =>
  apiError(c, 429, 'rate_limited', 'too many requests; try again later', {}, { 'retry-after': String(retryAfter) });

/** A fixed one-minute window per client address. */
export function rateLimit(options: { perMinute: number; trustProxy: boolean; now: () => Date }): MiddlewareHandler {
  const budget = minuteBudget(options.perMinute, options.now);
  return async (c, next) => {
    const retryAfter = budget.hit(clientAddress(c, options.trustProxy));
    if (retryAfter !== undefined) return tooManyRequests(c, retryAfter);
    await next();
  };
}
