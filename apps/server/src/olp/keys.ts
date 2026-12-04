/**
 * The license server's signing keys, one per algorithm, created on first use and kept in the
 * database (which is never committed). Their public halves are published as a JWKS so resource
 * servers can verify License tokens offline.
 *
 * License tokens and receipts each have their own algorithm: ES256, or the post-quantum
 * ML-DSA-65 (FIPS 204; RFC 9964). Receipts never expire, so after a change of algorithm the
 * earlier key stays published and its receipts still verify. A key marked inactive in the
 * database is neither published nor accepted.
 *
 * This server accepts tokens only in the configured algorithm, and a receipt in another one
 * only if it is the one it issued. The JWKS alone says neither: someone verifying offline gains
 * nothing from a change unless they pin the token algorithm and compare such a receipt with
 * `/v1/licenses/{id}/receipt`.
 */

import type { DatabaseSync } from 'node:sqlite';
import {
  SignJWT,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  type JWK,
  type JWTPayload,
} from 'jose';

export const SIGNING_ALGS = ['ES256', 'ML-DSA-65'] as const;
export type SigningAlg = (typeof SIGNING_ALGS)[number];

export interface SigningAlgs {
  readonly tokenAlg?: SigningAlg | undefined;
  readonly receiptAlg?: SigningAlg | undefined;
}

/** jose's WebCrypto key type; Node's typings have no global CryptoKey type. */
type PrivateKey = Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];

interface SigningKey {
  readonly kid: string;
  readonly privateKey: PrivateKey;
  readonly publicJwk: JWK;
}

const seconds = (date: Date) => Math.floor(date.getTime() / 1000);

/** JWS `typ` of license receipts. */
export const RECEIPT_TYPE = 'grantmark-receipt+jwt';

export class KeyStore {
  private readonly db: DatabaseSync;
  private readonly issuer: string;
  private readonly now: () => Date;
  private readonly tokenAlg: SigningAlg;
  private readonly receiptAlg: SigningAlg;
  private readonly keys = new Map<SigningAlg, Promise<SigningKey>>();

  constructor(db: DatabaseSync, issuer: string, now: () => Date = () => new Date(), algs: SigningAlgs = {}) {
    this.db = db;
    this.issuer = issuer;
    this.now = now;
    this.tokenAlg = algs.tokenAlg ?? 'ES256';
    this.receiptAlg = algs.receiptAlg ?? 'ES256';
  }

  /** Loads or creates the algorithm's key once; a failed attempt is forgotten so the next call tries again. */
  private signingKey(alg: SigningAlg): Promise<SigningKey> {
    let key = this.keys.get(alg);
    if (key === undefined) {
      key = this.loadOrCreate(alg).catch((error: unknown) => {
        this.keys.delete(alg);
        throw error;
      });
      this.keys.set(alg, key);
    }
    return key;
  }

  private async loadOrCreate(alg: SigningAlg): Promise<SigningKey> {
    const rows = this.db.prepare('SELECT * FROM signing_keys WHERE active = 1 ORDER BY created_at').all() as {
      kid: string;
      private_jwk: string;
      public_jwk: string;
    }[];
    for (const row of rows) {
      const publicJwk = JSON.parse(row.public_jwk) as JWK;
      if (publicJwk.alg !== alg) continue;
      const privateKey = (await importJWK(JSON.parse(row.private_jwk) as JWK, alg)) as PrivateKey;
      return { kid: row.kid, privateKey, publicJwk };
    }

    const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
    const exported = await exportJWK(publicKey);
    const kid = await calculateJwkThumbprint(exported);
    const publicJwk: JWK = { ...exported, kid, alg, use: 'sig' };
    this.db
      .prepare('INSERT INTO signing_keys (kid, private_jwk, public_jwk, created_at, active) VALUES (?, ?, ?, ?, 1)')
      .run(kid, JSON.stringify(await exportJWK(privateKey)), JSON.stringify(publicJwk), this.now().toISOString());
    return { kid, privateKey, publicJwk };
  }

  /**
   * The public keys of every active signing key, of earlier algorithms too, after making sure
   * the configured ones exist. Called at startup, it also shows at once that the runtime
   * supports the algorithms.
   */
  async jwks(): Promise<{ keys: JWK[] }> {
    await Promise.all([this.signingKey(this.tokenAlg), this.signingKey(this.receiptAlg)]);
    const rows = this.db.prepare('SELECT public_jwk FROM signing_keys WHERE active = 1 ORDER BY created_at, kid').all() as { public_jwk: string }[];
    return { keys: rows.map((row) => JSON.parse(row.public_jwk) as JWK) };
  }

  async sign(claims: JWTPayload, issuedAt: Date, expiresAt: Date): Promise<string> {
    const { kid, privateKey } = await this.signingKey(this.tokenAlg);
    return new SignJWT(claims)
      .setProtectedHeader({ alg: this.tokenAlg, kid, typ: 'JWT' })
      .setIssuer(this.issuer)
      .setIssuedAt(seconds(issuedAt))
      .setExpirationTime(seconds(expiresAt))
      .sign(privateKey);
  }

  /**
   * A public receipt: no expiry, and a distinct `typ` so it can never pass as an access token.
   */
  async signReceipt(claims: JWTPayload, issuedAt: Date): Promise<string> {
    const { kid, privateKey } = await this.signingKey(this.receiptAlg);
    return new SignJWT(claims)
      .setProtectedHeader({ alg: this.receiptAlg, kid, typ: RECEIPT_TYPE })
      .setIssuer(this.issuer)
      .setIssuedAt(seconds(issuedAt))
      .sign(privateKey);
  }

  /**
   * The claims of a receipt signed by one of this server's keys, or undefined. A receipt in an
   * algorithm other than the configured one (`isOtherAlgorithm`) has only that signature's
   * strength, so a caller with the issued receipts at hand compares it with them too.
   */
  async verifyReceipt(receipt: string): Promise<JWTPayload | undefined> {
    try {
      const { payload } = await jwtVerify(receipt, createLocalJWKSet(await this.jwks()), {
        issuer: this.issuer,
        algorithms: [...SIGNING_ALGS],
        typ: RECEIPT_TYPE,
      });
      return payload;
    } catch {
      return undefined;
    }
  }

  /** Whether a receipt that verified was signed with another algorithm than new receipts are. */
  isOtherAlgorithm(receipt: string): boolean {
    return decodeProtectedHeader(receipt).alg !== this.receiptAlg;
  }

  /** The verified claims, or undefined for any invalid, expired or foreign token. */
  async verify(token: string, at: Date): Promise<JWTPayload | undefined> {
    try {
      const { payload } = await jwtVerify(token, createLocalJWKSet(await this.jwks()), {
        issuer: this.issuer,
        algorithms: [this.tokenAlg],
        typ: 'JWT',
        requiredClaims: ['exp'],
        currentDate: at,
      });
      return payload;
    } catch {
      return undefined;
    }
  }
}
