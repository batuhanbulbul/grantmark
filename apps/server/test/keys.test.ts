import { SignJWT, createLocalJWKSet, decodeProtectedHeader, generateKeyPair, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';
import { openDatabase } from '../src/db';
import { KeyStore } from '../src/olp/keys';

const ISSUER = 'https://license.grantmark.example/olp';

describe('KeyStore', () => {
  it('creates one ES256 key on first use and keeps it', async () => {
    const db = openDatabase(':memory:');
    const first = await new KeyStore(db, ISSUER).jwks();
    const again = await new KeyStore(db, ISSUER).jwks();
    expect(first.keys).toHaveLength(1);
    expect(again).toEqual(first);
    expect(first.keys[0]).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    expect(first.keys[0]?.kid).toMatch(/^[\w-]{43}$/);
  });

  it('tries to load the key again after a failed attempt, instead of remembering the failure', async () => {
    const db = openDatabase(':memory:');
    const store = new KeyStore(db, ISSUER);
    db.exec('ALTER TABLE signing_keys RENAME TO signing_keys_away');
    await expect(store.jwks()).rejects.toThrow();
    db.exec('ALTER TABLE signing_keys_away RENAME TO signing_keys');
    await expect(store.jwks()).resolves.toMatchObject({ keys: [{ alg: 'ES256' }] });
  });

  it('publishes only the public key', async () => {
    const { keys } = await new KeyStore(openDatabase(':memory:'), ISSUER).jwks();
    expect(keys[0]).not.toHaveProperty('d');
  });

  it('signs tokens it can verify, with the issuer and key id', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER);
    const token = await store.sign({ jti: 'lic_1', sub: 'demo-studio' }, new Date('2026-10-01T00:00:00Z'), new Date('2026-10-31T00:00:00Z'));
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ES256', typ: 'JWT', kid: (await store.jwks()).keys[0]?.kid });
    const claims = await store.verify(token, new Date('2026-10-02T00:00:00Z'));
    expect(claims).toMatchObject({ jti: 'lic_1', sub: 'demo-studio', iss: ISSUER });
  });

  it('rejects expired, tampered and foreign tokens', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER);
    const token = await store.sign({ jti: 'lic_1' }, new Date('2026-10-01T00:00:00Z'), new Date('2026-10-31T00:00:00Z'));
    expect(await store.verify(token, new Date('2026-11-01T00:00:00Z'))).toBeUndefined();

    const [header, payload, signature] = token.split('.');
    const tampered = `${header}.${Buffer.from(JSON.stringify({ jti: 'lic_2', iss: ISSUER })).toString('base64url')}.${signature}`;
    expect(await store.verify(tampered, new Date('2026-10-02T00:00:00Z'))).toBeUndefined();
    expect(payload).toBeDefined();

    const { privateKey } = await generateKeyPair('ES256');
    const foreign = await new SignJWT({ jti: 'lic_1' })
      .setProtectedHeader({ alg: 'ES256', kid: (await store.jwks()).keys[0]!.kid! })
      .setIssuer(ISSUER)
      .sign(privateKey);
    expect(await store.verify(foreign, new Date('2026-10-02T00:00:00Z'))).toBeUndefined();
    expect(await store.verify('not.a.token', new Date('2026-10-02T00:00:00Z'))).toBeUndefined();
  });

  it('rejects tokens from another issuer', async () => {
    const db = openDatabase(':memory:');
    const token = await new KeyStore(db, 'https://other.example/olp').sign({ jti: 'x' }, new Date(), new Date(Date.now() + 60_000));
    expect(await new KeyStore(db, ISSUER).verify(token, new Date())).toBeUndefined();
  });
});

describe('KeyStore with ML-DSA-65', () => {
  const issued = new Date('2026-10-01T00:00:00Z');
  const expires = new Date('2026-10-31T00:00:00Z');
  const during = new Date('2026-10-02T00:00:00Z');
  const algs = (keys: { alg?: string }[]) => keys.map((k) => k.alg).sort();

  it('signs receipts with ML-DSA-65 and keeps ES256 for tokens', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER, () => issued, { receiptAlg: 'ML-DSA-65' });
    const receipt = await store.signReceipt({ jti: 'lic_1' }, issued);
    const token = await store.sign({ jti: 'lic_1' }, issued, expires);
    expect(decodeProtectedHeader(receipt)).toMatchObject({ alg: 'ML-DSA-65', typ: 'grantmark-receipt+jwt' });
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ES256', typ: 'JWT' });
    expect(Buffer.from(receipt.split('.')[2]!, 'base64url')).toHaveLength(3309);
    expect(await store.verifyReceipt(receipt)).toMatchObject({ jti: 'lic_1' });
    expect(await store.verify(token, during)).toMatchObject({ jti: 'lic_1' });
  });

  it('publishes both public keys, and a verifier can check a receipt with them alone', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER, () => issued, { receiptAlg: 'ML-DSA-65' });
    const { keys } = await store.jwks();
    expect(algs(keys)).toEqual(['ES256', 'ML-DSA-65']);
    for (const key of keys) {
      expect(key).not.toHaveProperty('d');
      expect(key).not.toHaveProperty('priv');
    }
    expect(keys.find((k) => k.alg === 'ML-DSA-65')).toMatchObject({ kty: 'AKP', use: 'sig' });
    const receipt = await store.signReceipt({ jti: 'lic_1' }, issued);
    const { payload } = await jwtVerify(receipt, createLocalJWKSet({ keys }), { issuer: ISSUER });
    expect(payload.jti).toBe('lic_1');
  });

  it('uses one ML-DSA-65 key when both are set to it, and signs tokens with it', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER, () => issued, { tokenAlg: 'ML-DSA-65', receiptAlg: 'ML-DSA-65' });
    const token = await store.sign({ jti: 'lic_1' }, issued, expires);
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: 'ML-DSA-65' });
    expect(await store.verify(token, during)).toMatchObject({ jti: 'lic_1' });
    expect(algs((await store.jwks()).keys)).toEqual(['ML-DSA-65']);
  });

  it('creates one key per algorithm when signatures are requested at the same time', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER, () => issued, { receiptAlg: 'ML-DSA-65' });
    await Promise.all([store.jwks(), store.signReceipt({ jti: 'a' }, issued), store.signReceipt({ jti: 'b' }, issued), store.sign({ jti: 'c' }, issued, expires)]);
    expect((await store.jwks()).keys).toHaveLength(2);
  });

  it('keeps verifying receipts signed before the algorithm changed, and keeps their key published', async () => {
    const db = openDatabase(':memory:');
    const before = new KeyStore(db, ISSUER, () => issued);
    const old = await before.signReceipt({ jti: 'lic_old' }, issued);
    const oldKid = (await before.jwks()).keys[0]!.kid;
    const after = new KeyStore(db, ISSUER, () => during, { receiptAlg: 'ML-DSA-65', tokenAlg: 'ML-DSA-65' });
    expect(await after.verifyReceipt(old)).toMatchObject({ jti: 'lic_old' });
    expect((await after.jwks()).keys.map((k) => k.kid)).toContain(oldKid);
    const again = new KeyStore(db, ISSUER, () => during, { receiptAlg: 'ML-DSA-65', tokenAlg: 'ML-DSA-65' });
    expect(await again.jwks()).toEqual(await after.jwks());
  });

  it('accepts tokens only in the configured token algorithm', async () => {
    const db = openDatabase(':memory:');
    const old = await new KeyStore(db, ISSUER, () => issued).sign({ jti: 'lic_1' }, issued, expires);
    const after = new KeyStore(db, ISSUER, () => during, { tokenAlg: 'ML-DSA-65' });
    expect(await after.verify(old, during)).toBeUndefined();
  });

  it('neither publishes nor accepts a key the operator has retired', async () => {
    const db = openDatabase(':memory:');
    const before = new KeyStore(db, ISSUER, () => issued);
    const receipt = await before.signReceipt({ jti: 'lic_1' }, issued);
    const token = await before.sign({ jti: 'lic_1' }, issued, expires);
    const retired = (await before.jwks()).keys[0]!.kid!;
    db.prepare('UPDATE signing_keys SET active = 0 WHERE kid = ?').run(retired);
    const after = new KeyStore(db, ISSUER, () => during);
    expect((await after.jwks()).keys.map((k) => k.kid)).not.toContain(retired);
    expect(await after.verifyReceipt(receipt)).toBeUndefined();
    expect(await after.verify(token, during)).toBeUndefined();
  });

  it('rejects a changed ML-DSA-65 receipt', async () => {
    const store = new KeyStore(openDatabase(':memory:'), ISSUER, () => issued, { receiptAlg: 'ML-DSA-65' });
    const [header, , signature] = (await store.signReceipt({ jti: 'lic_1' }, issued)).split('.');
    const changed = `${header}.${Buffer.from(JSON.stringify({ jti: 'lic_2', iss: ISSUER })).toString('base64url')}.${signature}`;
    expect(await store.verifyReceipt(changed)).toBeUndefined();
  });
});
