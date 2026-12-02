/** Security headers for every response, and a per-address rate limit for public endpoints. */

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
    if (forwarded) return forwarded;
  }
  const incoming = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming;
  return incoming?.socket?.remoteAddress ?? 'unknown';
}

/**
 * A fixed one-minute window per key. `hit` counts one request, or `weight` units of it, and
 * returns the seconds to wait when it does not fit in what is left of the limit, or undefined.
 * A refused request is not counted, so a heavy one does not use up room a lighter one fits in.
 */
export function minuteBudget(perMinute: number, now: () => Date): { hit(key: string, weight?: number): number | undefined } {
  const windows = new Map<string, { start: number; count: number }>();
  return {
    hit(key, weight = 1) {
      const time = now().getTime();
      let window = windows.get(key);
      if (window === undefined || time - window.start >= 60_000) {
        window = { start: time, count: 0 };
        windows.set(key, window);
        // Forget old windows so the map cannot grow without bound.
        if (windows.size > 10_000) {
          for (const [k, w] of windows) if (time - w.start >= 60_000) windows.delete(k);
        }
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
