import { createHash } from 'node:crypto';
import { HCS_NAMESPACE, RSL_NAMESPACE } from '@grantmark/hcs';
import { DEVNET_GENESIS_HASH, type ParsedTransaction, type SolanaRpc } from '@grantmark/payments';
import { parsedTransactionFor } from '@grantmark/payments/testing';
import { Stamper, loadTestPki, placeholderPng } from '@grantmark/stamp';
import { decodeProtectedHeader } from 'jose';
import { crc32 } from 'node:zlib';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createApp, createServices, type Services } from '../src/app';
import { loadConfig } from '../src/config';
import { openDatabase } from '../src/db';
import { STAMP_FIXED_BYTES } from '../src/licenses/routes';
import { MAX_WINDOWS, clientNetwork, minuteBudget } from '../src/protection';
import { seedPersonas } from '../src/seed';

const BASE = 'https://grantmark.test';
const config = loadConfig({ PUBLIC_BASE_URL: BASE, REGISTRY_ID: 'https://grantmark.test/registry', LICENSE_SERVER_URL: 'https://grantmark.test/olp' });
const TEST_HCSI = 'HCSI-0000-0039-Z';
const FREE_HCRN = 'HCRN-0000-006E-N';
const MIRA = 'HCRN-0000-0068-F';
const PAYER = '9Qt7tfh823nacfZWuRcopkM399JtzELspLTEZW3qMk3t';
const SIGNATURE = '3dfrHDr5si57QTrXMR2w6Q33Np1A2EudDEU2WebaXjuz1y8KT9A8UokSCJD3XCr1rvaRBhJ88o4x7GKSxVMUygPg';
const LEGAL = '<legal type="attestation">true</legal><legal type="contact">mailto:rights@test-subject.example</legal>';
const FREE_LICENSE = `<license><permits type="usage">hcs:ai-generate</permits>${LEGAL}</license>`;
const PKI = loadTestPki();

class FakeRpc implements SolanaRpc {
  finalized = new Map<string, ParsedTransaction>();
  async getLatestBlockhash() {
    return { blockhash: DEVNET_GENESIS_HASH, lastValidBlockHeight: 1000n };
  }
  async getTransaction(signature: string) {
    return this.finalized.get(signature) ?? null;
  }
  async getGenesisHash() {
    return DEVNET_GENESIS_HASH;
  }
  async getSignaturesForAddress() {
    return [];
  }
}

const person = {
  '@context': 'https://schema.org',
  '@id': `https://id.humanconsent.org/${TEST_HCSI}`,
  '@type': 'Person',
  additionalType: 'https://humanconsent.org/schemas/identity',
  name: 'Test Subject',
  description: 'Fictional person created for Grantmark tests.',
  identifier: [{ '@type': 'PropertyValue', propertyID: 'OfficialPage', url: 'https://personas.grantmark.example/test-subject' }],
};

let clock: Date;
let rpc: FakeRpc;
let services: Services;
let db: ReturnType<typeof openDatabase>;
let app: ReturnType<typeof createApp>;

beforeEach(() => {
  clock = new Date('2026-09-20T10:00:00Z');
  rpc = new FakeRpc();
  db = openDatabase(':memory:');
  services = createServices(db, config, () => clock, { solanaRpc: rpc, signing: PKI });
  seedPersonas(services.registry, config);
  services.registry.putSubject({ ...person, birthDate: '1985-05-05' });
  services.registry.publish(
    `<rsl xmlns="${RSL_NAMESPACE}" xmlns:hcs="${HCS_NAMESPACE}"><hcs:right registry="${config.registryId}" registration-id="${FREE_HCRN}" ` +
      `issued="2026-09-01T00:00:00Z" subject="identity" subject-scope="image likeness" subject-id="${TEST_HCSI}" server="${config.licenseServerUrl}">` +
      `<schema type="application/ld+json">${JSON.stringify(person)}</schema>${FREE_LICENSE}</hcs:right></rsl>`,
  );
  services.payees.setRightsHolderWallet(MIRA, '75AjMdh7Gn1TLigfze541AVJGJ4TyqBEaRZk3pozfBza');
  services.clients.create('Demo Studio', { clientId: 'demo-studio', secret: 'demo-studio-secret-value' });
  app = createApp(services, config);
  clock = new Date('2026-10-01T12:00:00Z');
});

const basic = `Basic ${Buffer.from('demo-studio:demo-studio-secret-value').toString('base64')}`;
const json = async (response: Response) => (await response.json()) as Record<string, any>;
const tokenRequest = (form: Record<string, string>) =>
  app.request('/olp/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    body: new URLSearchParams({ grant_type: 'client_credentials', ...form }).toString(),
  });

async function freeLicense() {
  const body = await json(await tokenRequest({ license: FREE_LICENSE, resource: FREE_HCRN }));
  return { id: String(body.license_id), token: String(body.access_token) };
}

async function paidLicense() {
  const offer = new TextDecoder().decode(services.registry.declaration(MIRA)!.content).match(/<license>[\s\S]*?<\/license>/)![0];
  const form = { license: offer, resource: MIRA, scope: 'image' };
  const { payment } = await json(await tokenRequest({ ...form, payer: PAYER }));
  rpc.finalized.set(SIGNATURE, parsedTransactionFor(services.payments.get(payment.id)!.request, { signature: SIGNATURE, paidAt: new Date(clock.getTime() + 5_000) }));
  const body = await json(await tokenRequest({ ...form, payment_id: payment.id, payment_evidence: SIGNATURE }));
  return { id: String(body.license_id), token: String(body.access_token) };
}

async function stamped(license: { id: string; token: string }, mode?: 'sidecar') {
  const image = placeholderPng(64, 48, 5);
  const form = new FormData();
  form.set('image', new File([image], 'generated.png', { type: 'image/png' }));
  if (mode) form.set('mode', mode);
  const response = await app.request(`/v1/licenses/${license.id}/stamp`, { method: 'POST', headers: { authorization: `License ${license.token}` }, body: form });
  return { original: image, output: new Uint8Array(await response.arrayBuffer()) };
}

function postStamp(license: { id: string; token: string }, image: Uint8Array, type: string, mode?: 'sidecar') {
  const form = new FormData();
  form.set('image', new File([image], 'image', { type }));
  if (mode) form.set('mode', mode);
  return app.request(`/v1/licenses/${license.id}/stamp`, { method: 'POST', headers: { authorization: `License ${license.token}` }, body: form });
}

function verify(image: Uint8Array, manifest?: Uint8Array, type = 'image/png') {
  const form = new FormData();
  form.set('image', new File([image], 'check', { type }));
  if (manifest) form.set('manifest', new File([manifest], 'check.c2pa', { type: 'application/c2pa' }));
  return app.request('/v1/verify', { method: 'POST', body: form });
}

function tamper(png: Uint8Array): Uint8Array {
  const copy = new Uint8Array(png);
  const view = new DataView(copy.buffer);
  for (let offset = 8; offset < copy.length; ) {
    const length = view.getUint32(offset);
    if (new TextDecoder().decode(copy.subarray(offset + 4, offset + 8)) === 'IDAT') {
      const target = offset + 8 + length - 5;
      copy[target] = copy[target]! ^ 0xff;
      view.setUint32(offset + 8 + length, crc32(copy.subarray(offset + 4, offset + 8 + length)));
      return copy;
    }
    offset += 12 + length;
  }
  throw new Error('no IDAT');
}

describe('POST /v1/verify', () => {
  it('confirms a stamped image under an active license', async () => {
    const license = await freeLicense();
    const { output } = await stamped(license);
    const response = await verify(output);
    expect(response.status).toBe(200);
    const result = await json(response);
    expect(result).toMatchObject({
      verdict: { status: 'licensed' },
      manifest: { found: true, embedded: true, validation_state: 'Trusted', trusted: true, trust: 'Trusted (test PKI)', failures: [] },
      asset: { sha256: createHash('sha256').update(output).digest('hex'), registered: true, licenses: [license.id] },
      license: { license_id: license.id, status: 'active', current_permission: { permitted: true } },
      receipt: { present: true, valid: true, matches_license: true },
      payment: { on_chain: 'none' },
    });
    expect(result.consent_references[0].uri).toBe(`${BASE}/v1/licenses/${license.id}`);
    expect(result.verdict.warnings).toEqual([]);
  });

  it('re-checks the payment on devnet for a paid license', async () => {
    const { output } = await stamped(await paidLicense());
    const result = await json(await verify(output));
    expect(result.verdict.status).toBe('licensed');
    expect(result.payment).toMatchObject({
      on_chain: 'verified',
      transaction_signature: SIGNATURE,
      explorer_url: `https://explorer.solana.com/tx/${SIGNATURE}?cluster=devnet`,
    });
  });

  it('warns when the payment cannot be found on-chain any more', async () => {
    const { output } = await stamped(await paidLicense());
    rpc.finalized.clear();
    const result = await json(await verify(output));
    expect(result.payment.on_chain).toBe('not_found');
    expect(result.verdict.status).toBe('licensed');
    expect(result.verdict.warnings.join(' ')).toMatch(/payment/i);
  });

  it('reports a payment it found without a block time as not re-checked, rather than missing', async () => {
    const { output } = await stamped(await paidLicense());
    rpc.finalized.set(SIGNATURE, { ...rpc.finalized.get(SIGNATURE)!, blockTime: null });
    const result = await json(await verify(output));
    expect(result.payment).toMatchObject({ on_chain: 'unavailable', reason: expect.stringMatching(/block time/) });
  });

  it('verifies a sidecar manifest against the unchanged image', async () => {
    const { original, output } = await stamped(await freeLicense(), 'sidecar');
    const result = await json(await verify(original, output));
    expect(result.verdict.status).toBe('licensed');
    expect(result.manifest.embedded).toBe(false);
  });

  it('says so when a sidecar is not the one this server signed for the image', async () => {
    // The register holds the unchanged image, so anyone can pair it with a manifest of their own.
    const license = await paidLicense();
    const { original, output } = await stamped(license, 'sidecar');
    expect((await json(await verify(original, output))).verdict).toMatchObject({ status: 'licensed', warnings: [] });

    const { receipt } = await json(await app.request(`/v1/licenses/${license.id}/receipt`));
    const own = { image: original, mimeType: 'image/png', licenseUrl: `${BASE}/v1/licenses/${license.id}`, title: 'made up', mode: 'sidecar' } as const;
    const bare = await json(await verify(original, (await new Stamper(PKI).stamp(own)).manifest));
    expect(bare.verdict.status).toBe('licensed');
    expect(bare.verdict.warnings).toEqual([expect.stringMatching(/no record of signing this manifest/), expect.stringMatching(/carries no receipt/)]);
    // The license was paid for, whatever a manifest leaves out.
    expect(bare).toMatchObject({ receipt: { present: false }, payment: { on_chain: 'verified', transaction_signature: SIGNATURE } });

    // A copy of the public receipt makes it no more genuine.
    const copied = await json(await verify(original, (await new Stamper(PKI).stamp({ ...own, receipt: String(receipt) })).manifest));
    expect(copied.receipt).toMatchObject({ valid: true, matches_license: true });
    expect(copied.verdict.warnings).toEqual([expect.stringMatching(/no record of signing this manifest/)]);
  });

  it('says so when an image stamped with a sidecar came with a manifest of its own', async () => {
    const license = await freeLicense();
    const webp = new Uint8Array(Buffer.from('UklGRh4AAABXRUJQVlA4TBEAAAAvB8ABAAdQlOIVuf+BiOh/AAA=', 'base64'));
    const foreign = await new Stamper(PKI).stamp({ image: webp, mimeType: 'image/webp', licenseUrl: `${BASE}/v1/licenses/${license.id}` });
    const response = await postStamp(license, foreign.image, 'image/webp', 'sidecar');
    expect(response.status).toBe(200);
    const own = await json(await verify(foreign.image, undefined, 'image/webp'));
    expect(own.manifest.embedded).toBe(true);
    expect(own.verdict.warnings.join(' ')).toMatch(/no record of signing this manifest/);
    const ours = await json(await verify(foreign.image, new Uint8Array(await response.arrayBuffer()), 'image/webp'));
    expect(ours.verdict).toMatchObject({ status: 'licensed', warnings: [] });
  });

  it('refuses a sidecar that would not cover the image, and registers nothing', async () => {
    const license = await freeLicense();
    const foreign = await new Stamper(PKI).stamp({ image: placeholderPng(32, 32, 12), mimeType: 'image/png', licenseUrl: `${BASE}/v1/licenses/${license.id}` });
    const response = await postStamp(license, foreign.image, 'image/png', 'sidecar');
    expect(response.status).toBe(400);
    expect((await json(response)).error_description).toMatch(/already carries a C2PA manifest/);
    expect(services.licenses.assets(license.id)).toEqual([]);
  });

  it('checks no payment for a manifest that names no license of this server', async () => {
    const paid = await paidLicense();
    const { receipt } = await json(await app.request(`/v1/licenses/${paid.id}/receipt`));
    for (const [licenseUrl, status] of [
      ['https://other-authority.example/licenses/1', 'unknown_authority'],
      [`${BASE}/v1/licenses/lic_NONE`, 'unknown_license'],
    ]) {
      const image = await new Stamper(PKI).stamp({ image: placeholderPng(32, 32, 14), mimeType: 'image/png', licenseUrl: licenseUrl!, receipt: String(receipt) });
      const result = await json(await verify(image.image));
      expect(result.verdict.status).toBe(status);
      expect(result.payment).toEqual({ on_chain: 'none' });
      expect(result.verdict.warnings.join(' ')).toMatch(/different license/);
    }
  });

  it('checks the payment of the license, not that of another receipt in the manifest', async () => {
    const paid = await paidLicense();
    const free = await freeLicense();
    const { receipt } = await json(await app.request(`/v1/licenses/${paid.id}/receipt`));
    const image = await new Stamper(PKI).stamp({
      image: placeholderPng(32, 32, 13),
      mimeType: 'image/png',
      licenseUrl: `${BASE}/v1/licenses/${free.id}`,
      receipt: String(receipt),
    });
    const result = await json(await verify(image.image));
    expect(result).toMatchObject({ receipt: { valid: true, matches_license: false }, payment: { on_chain: 'none' } });
    expect(result.verdict.warnings.join(' ')).toMatch(/different license/);
  });

  it('reports a change after stamping', async () => {
    const { output } = await stamped(await freeLicense());
    const result = await json(await verify(tamper(output)));
    expect(result.verdict.status).toBe('tampered');
    expect(result.asset.registered).toBe(false);
    // The signer is the trusted one: what is wrong is the image.
    expect(result.verdict.warnings.join(' ')).not.toMatch(/signer/);
  });

  it('reports an image without Content Credentials', async () => {
    const result = await json(await verify(placeholderPng(32, 32, 9)));
    expect(result.verdict.status).toBe('no_credentials');
    expect(result.license).toBeNull();
  });

  it('says a license was valid when stamped but new uses are no longer permitted after a withdrawal', async () => {
    const { output } = await stamped(await freeLicense());
    const current = new TextDecoder().decode(services.registry.declaration(FREE_HCRN)!.content);
    services.registry.publish(current.replace('subject="identity"', 'subject="identity" status="withdrawn"'));
    clock = new Date(clock.getTime() + 60_000);
    const result = await json(await verify(output));
    expect(result.verdict.status).toBe('licensed_before_change');
    expect(result.verdict.summary).toMatch(/no longer/);
  });

  it('reports an expired license', async () => {
    const { output } = await stamped(await freeLicense());
    clock = new Date(clock.getTime() + 31 * 24 * 60 * 60 * 1000);
    expect((await json(await verify(output))).verdict.status).toBe('expired');
  });

  it('does not vouch for consent authorities other than this server', async () => {
    const foreign = await new Stamper(PKI).stamp({
      image: placeholderPng(32, 32, 6),
      mimeType: 'image/png',
      licenseUrl: 'https://other-authority.example/licenses/123',
    });
    const result = await json(await verify(foreign.image));
    expect(result.verdict.status).toBe('unknown_authority');
    expect(result.manifest.trusted).toBe(true);
  });

  it('warns about a receipt that does not verify', async () => {
    const license = await freeLicense();
    const forged = await new Stamper(PKI).stamp({
      image: placeholderPng(32, 32, 7),
      mimeType: 'image/png',
      licenseUrl: `${BASE}/v1/licenses/${license.id}`,
      receipt: 'eyJhbGciOiJub25lIn0.e30.',
    });
    const result = await json(await verify(forged.image));
    expect(result.receipt).toMatchObject({ present: true, valid: false });
    expect(result.verdict.warnings.join(' ')).toMatch(/receipt/i);
    expect(result.verdict.status).toBe('not_registered');
  });

  it('does not call an image licensed that this server never stamped, even with a genuine receipt', async () => {
    // Anyone can sign with the public test PKI and copy a license's public receipt into a
    // manifest that points at the license. Only the asset register says what was stamped.
    const license = await paidLicense();
    const { receipt } = await json(await app.request(`/v1/licenses/${license.id}/receipt`));
    const foreign = await new Stamper(PKI).stamp({
      image: placeholderPng(32, 32, 10),
      mimeType: 'image/png',
      licenseUrl: `${BASE}/v1/licenses/${license.id}`,
      receipt: String(receipt),
    });
    const result = await json(await verify(foreign.image));
    expect(result).toMatchObject({
      verdict: { status: 'not_registered' },
      manifest: { trusted: true },
      asset: { registered: false, licenses: [] },
      receipt: { valid: true, matches_license: true },
      payment: { on_chain: 'verified' },
    });
    expect(result.verdict.summary).toMatch(/not stamped/);
  });

  it('does not count an image stamped under one license as stamped under another', async () => {
    const first = await freeLicense();
    const second = await freeLicense();
    // A sidecar stamp registers the unchanged image, so the same bytes can carry a second
    // manifest that points at another license.
    const { original, output } = await stamped(first, 'sidecar');
    const relabelled = await new Stamper(PKI).stamp({
      image: original,
      mimeType: 'image/png',
      licenseUrl: `${BASE}/v1/licenses/${second.id}`,
      mode: 'sidecar',
    });
    expect((await json(await verify(original, output))).verdict.status).toBe('licensed');
    const result = await json(await verify(original, new Uint8Array(relabelled.manifest)));
    expect(result.verdict.status).toBe('not_registered');
    expect(result.asset.licenses).toEqual([first.id]);
  });

  it('does not confirm a payment whose receipt terms do not hash to the on-chain memo', async () => {
    const license = await paidLicense();
    const genuine = services.licenses.license(license.id)!.receiptJws!;
    const claims = JSON.parse(Buffer.from(genuine.split('.')[1]!, 'base64url').toString()) as Record<string, any>;
    claims.payment.commitment.amount = { value: '0.01', currency: 'USD' };
    const altered = await services.keys.signReceipt(claims, clock);
    const image = await new Stamper(PKI).stamp({
      image: placeholderPng(32, 32, 8),
      mimeType: 'image/png',
      licenseUrl: `${BASE}/v1/licenses/${license.id}`,
      receipt: altered,
    });
    const result = await json(await verify(image.image));
    expect(result.receipt).toMatchObject({ valid: true, matches_license: true });
    expect(result.payment).toMatchObject({ on_chain: 'failed' });
    expect(result.payment.reason).toMatch(/commitment/);
  });

  it('requires an image', async () => {
    const response = await app.request('/v1/verify', { method: 'POST', body: new FormData() });
    expect(response.status).toBe(400);
  });
});

describe('POST /v1/verify with ML-DSA-65 receipts', () => {
  const pqConfig = { ...config, receiptAlg: 'ML-DSA-65' as const };

  /** The same database served again with ML-DSA-65 receipts, as after a configuration change. */
  function switchAlgorithm() {
    services = createServices(db, pqConfig, () => clock, { solanaRpc: rpc, signing: PKI });
    app = createApp(services, pqConfig);
  }

  const withReceipt = async (id: string, receipt: string) =>
    (await new Stamper(PKI).stamp({ image: placeholderPng(32, 32, 11), mimeType: 'image/png', licenseUrl: `${BASE}/v1/licenses/${id}`, receipt })).image;

  it('stamps and verifies an image with an ML-DSA-65 receipt', async () => {
    switchAlgorithm();
    const license = await paidLicense();
    expect(decodeProtectedHeader(services.licenses.license(license.id)!.receiptJws!).alg).toBe('ML-DSA-65');
    const { output } = await stamped(license);
    const result = await json(await verify(output));
    expect(result).toMatchObject({ verdict: { status: 'licensed', warnings: [] }, receipt: { valid: true, matches_license: true }, payment: { on_chain: 'verified' } });
  });

  it('still accepts the ES256 receipt it issued before the change', async () => {
    const license = await freeLicense();
    const { output } = await stamped(license);
    switchAlgorithm();
    expect((await json(await verify(output))).receipt).toMatchObject({ valid: true, matches_license: true });
    expect((await json(await app.request(`/v1/verify?license=${license.id}`))).receipt).toMatchObject({ valid: true });
  });

  it('does not accept another receipt in the old algorithm, even one its old key signed', async () => {
    const license = await freeLicense();
    const old = services.keys;
    const genuine = services.licenses.license(license.id)!.receiptJws!;
    const claims = JSON.parse(Buffer.from(genuine.split('.')[1]!, 'base64url').toString()) as Record<string, any>;
    // What someone who can forge the old algorithm could make: new claims, a good signature.
    const forged = await old.signReceipt({ ...claims, forged: true }, clock);
    switchAlgorithm();
    const result = await json(await verify(await withReceipt(license.id, forged)));
    expect(result.receipt).toMatchObject({ present: true, valid: false });
    expect(result.payment).toMatchObject({ on_chain: 'none' });
    expect(result.verdict.warnings.join(' ')).toMatch(/receipt/i);
  });
});

describe('a body that is no form', () => {
  it.each(['/v1/verify', '/v1/licenses/ID/stamp'])('is answered 400 by POST %s', async (path) => {
    const license = await freeLicense();
    const response = await app.request(path.replace('ID', license.id), {
      method: 'POST',
      headers: { authorization: `License ${license.token}`, 'content-type': 'multipart/form-data; boundary=x' },
      body: 'no form at all',
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_request' });
  });
});

describe('stamping a file that is no image', () => {
  it('answers 400, registers nothing and still stamps the next image', async () => {
    const license = await freeLicense();
    const response = await postStamp(license, new Uint8Array(64), 'image/png');
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: 'invalid_request', error_description: 'the image cannot be stamped: it does not read as image/png' });
    expect(services.licenses.assets(license.id)).toEqual([]);
    const { output } = await stamped(license);
    expect((await json(await verify(output))).verdict.status).toBe('licensed');
  });

  it('answers 500, and logs why, when the fault is not the image', async () => {
    const license = await freeLicense();
    const failure = new Error('the signing key is gone');
    const stamp = vi.spyOn(Stamper.prototype, 'stamp').mockRejectedValue(failure);
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await postStamp(license, placeholderPng(32, 32, 1), 'image/png');
    expect(response.status).toBe(500);
    expect(await response.text()).not.toContain('signing key');
    expect(log).toHaveBeenCalledWith(failure);
    stamp.mockRestore();
    log.mockRestore();
  });
});

describe('stamping limits', () => {
  const limitedConfig = loadConfig({
    PUBLIC_BASE_URL: BASE,
    REGISTRY_ID: 'https://grantmark.test/registry',
    LICENSE_SERVER_URL: 'https://grantmark.test/olp',
    RATE_LIMIT_PER_MINUTE: '2',
    TRUST_PROXY: '1',
  });

  function stampFrom(target: ReturnType<typeof createApp>, address: string, license: { id: string; token?: string }) {
    const form = new FormData();
    form.set('image', new File([placeholderPng(16, 16, 3)], 'generated.png', { type: 'image/png' }));
    const headers: Record<string, string> = { 'x-forwarded-for': address };
    if (license.token !== undefined) headers.authorization = `License ${license.token}`;
    return target.request(`/v1/licenses/${license.id}/stamp`, { method: 'POST', headers, body: form });
  }

  it('limits stamping per client address before the token is checked, in its own budget', async () => {
    const limited = createApp(services, limitedConfig);
    // Like OLP clients, a studio gets five times the public limit (2 a minute here).
    const statuses = [];
    for (let i = 0; i < 11; i++) statuses.push((await stampFrom(limited, '203.0.113.1', { id: 'lic_UNKNOWN' })).status);
    expect(statuses).toEqual([...Array<number>(10).fill(401), 429]);
    // Stamping does not use up the address's budget for verification.
    const check = await limited.request('/v1/verify?license=lic_UNKNOWN', { headers: { 'x-forwarded-for': '203.0.113.1' } });
    expect(check.status).toBe(404);
  });

  it('limits stamping per license across addresses, counting only requests with a valid token', async () => {
    const limited = createApp(services, limitedConfig);
    const license = await freeLicense();
    // Requests without a valid token do not use up the license's budget.
    for (let i = 0; i < 4; i++) expect((await stampFrom(limited, `198.51.100.${i}`, { id: license.id })).status).toBe(401);
    const statuses = [];
    for (let i = 0; i < 3; i++) statuses.push((await stampFrom(limited, `203.0.113.${10 + i}`, license)).status);
    expect(statuses).toEqual([200, 200, 429]);
    // Another license has its own budget.
    expect((await stampFrom(limited, '203.0.113.20', await freeLicense())).status).toBe(200);
  });

  it('stops stamping server-wide, answering 503, once the signing budget of the minute is used up', async () => {
    const busy = createApp(
      services,
      loadConfig({
        PUBLIC_BASE_URL: BASE,
        REGISTRY_ID: 'https://grantmark.test/registry',
        LICENSE_SERVER_URL: 'https://grantmark.test/olp',
        RATE_LIMIT_PER_MINUTE: '100',
        TRUST_PROXY: '1',
        STAMP_MB_PER_MINUTE: '11',
      }),
    );
    const license = await freeLicense();
    // Each stamp weighs its bytes plus the fixed cost of a signature.
    const fits = Math.floor((11 * 1024 * 1024) / (placeholderPng(16, 16, 3).byteLength + STAMP_FIXED_BYTES));
    const statuses = [];
    for (let i = 0; i <= fits; i++) statuses.push((await stampFrom(busy, '203.0.113.30', license)).status);
    expect(statuses).toEqual([...Array<number>(fits).fill(200), 503]);
    // The budget is the server's: another address with another license waits too.
    const refused = await stampFrom(busy, '203.0.113.31', await freeLicense());
    expect(refused.status).toBe(503);
    expect(refused.headers.get('retry-after')).toMatch(/^\d+$/);
    expect(await refused.json()).toMatchObject({ error: 'temporarily_unavailable' });
    clock = new Date(clock.getTime() + 61_000);
    expect((await stampFrom(busy, '203.0.113.31', license)).status).toBe(200);
  });

  it('does not count a refused request against a weighted budget', () => {
    const budget = minuteBudget(10, () => clock);
    expect(budget.hit('server', 8)).toBeUndefined();
    expect(budget.hit('server', 8)).toBeGreaterThan(0);
    // The refused 8 left room for a smaller request.
    expect(budget.hit('server', 2)).toBeUndefined();
    expect(budget.hit('server', 1)).toBeGreaterThan(0);
  });
});

describe('minuteBudget with many keys', () => {
  it('forgets the oldest windows past its bound, and no others', () => {
    const budget = minuteBudget(1, () => clock);
    budget.hit('first');
    budget.hit('second');
    for (let i = 0; i < MAX_WINDOWS - 2; i++) budget.hit(`key-${i}`);
    expect(budget.hit('first')).toBeGreaterThan(0);
    budget.hit('one more'); // takes the place of `first`
    expect(budget.hit('second')).toBeGreaterThan(0);
    expect(budget.hit('first')).toBeUndefined();
  });

  it('starts a new window for a key after a minute, in the order the windows started', () => {
    const budget = minuteBudget(1, () => clock);
    budget.hit('a');
    clock = new Date(clock.getTime() + 30_000);
    budget.hit('b');
    clock = new Date(clock.getTime() + 30_000);
    expect(budget.hit('a')).toBeUndefined(); // now younger than b
    expect(budget.hit('b')).toBe(30);
    clock = new Date(clock.getTime() + 30_000);
    expect(budget.hit('b')).toBeUndefined();
    expect(budget.hit('a')).toBe(30);
  });
});

describe('clientNetwork', () => {
  it.each([
    ['203.0.113.9', '203.0.113.9'],
    ['::ffff:203.0.113.9', '203.0.113.9'],
    ['::ffff:cb00:7109', '203.0.113.9'],
    ['2001:db8:1:2:3:4:5:6', '2001:db8:1:2::/64'],
    ['2001:DB8:1:2::6', '2001:db8:1:2::/64'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['2001:db8:1:2:3:4:192.0.2.1', '2001:db8:1:2::/64'],
    ['fe80::1%eth0', 'fe80:0:0:0::/64'],
    ['::1', '0:0:0:0::/64'],
    ['1::', '1:0:0:0::/64'],
    ['203.0.113.9:51234', '203.0.113.9'],
    ['[2001:db8:1:2::6]:51234', '2001:db8:1:2::/64'],
    ['[2001:db8:1:2::6]', '2001:db8:1:2::/64'],
    ['[::ffff:203.0.113.9]:80', '203.0.113.9'],
    ['unknown', 'unknown'],
  ])('counts %s as %s', (address, network) => {
    expect(clientNetwork(address)).toBe(network);
  });
});

describe('GET /v1/verify?license=', () => {
  it('checks a license by id: record, receipt and on-chain payment', async () => {
    const license = await paidLicense();
    const result = await json(await app.request(`/v1/verify?license=${license.id}`));
    expect(result).toMatchObject({
      verdict: { status: 'licensed' },
      license: { license_id: license.id },
      receipt: { present: true, valid: true },
      payment: { on_chain: 'verified' },
    });
  });

  it('answers 404 for an unknown license', async () => {
    expect((await app.request('/v1/verify?license=lic_UNKNOWN')).status).toBe(404);
  });
});
