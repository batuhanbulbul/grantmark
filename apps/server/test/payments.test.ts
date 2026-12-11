import { DEVNET_GENESIS_HASH, type ParsedTransaction, type SignatureInfo, type SolanaPaymentRequest, type SolanaRpc } from '@grantmark/payments';
import { parsedTransactionFor } from '@grantmark/payments/testing';
import { beforeEach, describe, expect, it } from 'vitest';
import { createApp, createServices, type Services } from '../src/app';
import { loadConfig } from '../src/config';
import { openDatabase } from '../src/db';
import { seedPersonas } from '../src/seed';

const OPERATOR = 'GVJJ7rdGiXr5xaYbRwRbjfaJL7fmwRygFi1H6aGqDveb';
const RIGHTS_HOLDER = '75AjMdh7Gn1TLigfze541AVJGJ4TyqBEaRZk3pozfBza';
const PAYER = '9Qt7tfh823nacfZWuRcopkM399JtzELspLTEZW3qMk3t';
const SIGNATURE = '3dfrHDr5si57QTrXMR2w6Q33Np1A2EudDEU2WebaXjuz1y8KT9A8UokSCJD3XCr1rvaRBhJ88o4x7GKSxVMUygPg';
const OTHER_SIGNATURE = '2nswcx5mYMvEty8nZc7pAQ1QPnKACZyR7TJL9Mi1VRxMJQhG9BwvJnc69ZgdopQYNzPDsSkAoDqUzkKnSgVHn8rb';
const MIRA = 'HCRN-0000-0068-F';

const config = loadConfig({
  PUBLIC_BASE_URL: 'https://grantmark.test',
  REGISTRY_ID: 'https://grantmark.test/registry',
  LICENSE_SERVER_URL: 'https://grantmark.test/olp',
  OPERATOR_WALLET: OPERATOR,
});

class FakeRpc implements SolanaRpc {
  finalized = new Map<string, ParsedTransaction>();
  confirmed = new Map<string, ParsedTransaction>();
  history: SignatureInfo[] = [];
  blockhashes = 0;
  async getLatestBlockhash() {
    this.blockhashes++;
    return {
      blockhash: this.blockhashes === 1 ? DEVNET_GENESIS_HASH : '4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn',
      lastValidBlockHeight: BigInt(1000 + this.blockhashes),
    };
  }
  async getTransaction(signature: string, commitment: 'confirmed' | 'finalized') {
    return (commitment === 'finalized' ? this.finalized : this.confirmed).get(signature) ?? null;
  }
  async getGenesisHash() {
    return DEVNET_GENESIS_HASH;
  }
  async getSignaturesForAddress(_account: string, _limit: number): Promise<readonly SignatureInfo[]> {
    return this.history;
  }
}

let clock: Date;
let rpc: FakeRpc;
let services: Services;
let app: ReturnType<typeof createApp>;

beforeEach(() => {
  clock = new Date('2026-09-20T10:00:00Z');
  rpc = new FakeRpc();
  services = createServices(openDatabase(':memory:'), config, () => clock, { solanaRpc: rpc });
  seedPersonas(services.registry, config);
  services.payees.setRightsHolderWallet(MIRA, RIGHTS_HOLDER);
  services.clients.create('Demo Studio', { clientId: 'demo-studio', secret: 'demo-studio-secret-value' });
  services.clients.create('Other Studio', { clientId: 'other-studio', secret: 'other-studio-secret-value' });
  app = createApp(services, config);
  clock = new Date('2026-10-01T12:00:00Z');
});

const basic = (id = 'demo-studio', secret = 'demo-studio-secret-value') => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
const OTHER_CLIENT = basic('other-studio', 'other-studio-secret-value');

function offerOf(hcrn: string): string {
  const xml = new TextDecoder().decode(services.registry.declaration(hcrn)!.content);
  return xml.match(/<license>[\s\S]*?<\/license>/)![0];
}

function token(form: Record<string, string>, auth = basic()) {
  return app.request('/olp/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: auth },
    body: new URLSearchParams({ grant_type: 'client_credentials', license: offerOf(MIRA), resource: MIRA, scope: 'image', ...form }).toString(),
  });
}

const json = async (response: Response) => (await response.json()) as Record<string, any>;

async function startPayment(): Promise<{ id: string; request: SolanaPaymentRequest }> {
  const body = await json(await token({ payer: PAYER }));
  const id = String(body.payment.id);
  return { id, request: services.payments.get(id)!.request };
}

function payOnChain(request: SolanaPaymentRequest, options: { underpay?: boolean; commitment?: 'confirmed' | 'finalized' } = {}) {
  const tx = parsedTransactionFor(request, { signature: SIGNATURE, paidAt: new Date(clock.getTime() + 5_000), underpay: options.underpay });
  rpc.confirmed.set(SIGNATURE, tx);
  if (options.commitment !== 'confirmed') rpc.finalized.set(SIGNATURE, tx);
  return tx;
}

/** Adds a second memo to a recorded transaction, as a wallet can, and stores it again. */
function withSecondMemo(tx: ParsedTransaction, memo: string): ParsedTransaction {
  const own = tx.transaction.message.instructions.find((ix) => ix.program === 'spl-memo')!;
  const both = {
    ...tx,
    transaction: { ...tx.transaction, message: { ...tx.transaction.message, instructions: [...tx.transaction.message.instructions, { ...own, parsed: memo }] } },
  };
  const signature = tx.transaction.signatures[0]!;
  rpc.confirmed.set(signature, both);
  rpc.finalized.set(signature, both);
  return both;
}

describe('POST /olp/token: payment request (402, Grantmark extension)', () => {
  it('asks for the payer wallet before building a transaction', async () => {
    const response = await token({});
    expect(response.status).toBe(402);
    const body = await json(response);
    expect(body.error_description).toMatch(/payer/);
    expect(body.payment).toMatchObject({ status: 'requires_payment', accepts: [] });
    expect(body.payment.id).toBeUndefined();
  });

  it('returns an x402-shaped Solana devnet payment with the 90/10 split and an unsigned transaction', async () => {
    const response = await token({ payer: PAYER });
    expect(response.status).toBe(402);
    const { payment } = await json(response);
    expect(payment).toMatchObject({
      status: 'requires_payment',
      amount: { value: '5.00', currency: 'USD' },
      expires_at: '2026-10-01T12:10:00.000Z',
    });
    expect(payment.id).toMatch(/^pay_/);
    expect(payment.license_request).toMatch(/^lrq_/);
    expect(payment.accepts).toHaveLength(1);
    expect(payment.accepts[0]).toMatchObject({
      provider: 'solana-usdc-devnet',
      scheme: 'exact',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      asset: '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU',
      amount: '5000000',
      pay_to: [
        { role: 'rights_holder', wallet: RIGHTS_HOLDER, token_account: 'DeJGcDqExnXDaMc2TX4bG9A5hRQ5SPxszsb37Zq4kNj3', amount: '4500000' },
        { role: 'operator_fee', wallet: OPERATOR, token_account: expect.any(String), amount: '500000' },
      ],
      max_timeout_seconds: 600,
    });
    expect(payment.accepts[0].memo).toMatch(/^gm1:/);
    expect(payment.accepts[0].transaction.length).toBeGreaterThan(100);
  });

  it('rejects an invalid payer wallet', async () => {
    const response = await token({ payer: 'not-a-wallet' });
    expect(response.status).toBe(400);
    expect(await json(response)).toMatchObject({ error: 'invalid_request' });
  });

  it.each([
    ['the rights holder', RIGHTS_HOLDER],
    ['the operator', OPERATOR],
  ])('refuses a payer that is paid itself: %s', async (_, payer) => {
    const response = await token({ payer });
    expect(response.status).toBe(400);
    expect((await json(response)).error_description).toMatch(/pay from another wallet/);
    expect(services.payments.awaited(new Date(0))).toEqual([]);
  });

  it('asks for one transfer when the operator is the rights holder', async () => {
    const own = loadConfig({ PUBLIC_BASE_URL: 'https://grantmark.test', REGISTRY_ID: 'https://grantmark.test/registry', LICENSE_SERVER_URL: 'https://grantmark.test/olp', OPERATOR_WALLET: RIGHTS_HOLDER, OPERATOR_FEE_BPS: '5000' });
    services = createServices(openDatabase(':memory:'), own, () => clock, { solanaRpc: rpc });
    clock = new Date('2026-09-20T10:00:00Z');
    seedPersonas(services.registry, own);
    services.payees.setRightsHolderWallet(MIRA, RIGHTS_HOLDER);
    services.clients.create('Demo Studio', { clientId: 'demo-studio', secret: 'demo-studio-secret-value' });
    app = createApp(services, own);
    clock = new Date('2026-10-01T12:00:00Z');
    const { id, request } = await startPayment();
    expect(request.splits).toEqual([expect.objectContaining({ role: 'rights_holder', wallet: RIGHTS_HOLDER, amount: '5000000' })]);
    payOnChain(request);
    expect((await token({ payment_id: id, payment_evidence: SIGNATURE })).status).toBe(200);
  });

  it('refuses when the rights holder has no payee wallet', async () => {
    const response = await token({ payer: PAYER, license: offerOf('HCRN-0000-006B-J'), resource: 'HCRN-0000-006B-J' });
    expect(response.status).toBe(403);
    expect(await json(response)).toMatchObject({ error: 'invalid_license', reason_code: 'payment_unavailable' });
  });
});

describe('POST /olp/token: retry with payment evidence', () => {
  it('issues the license once the payment is finalized on devnet', async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(response.status).toBe(200);
    const body = await json(response);
    expect(body).toMatchObject({ token_type: 'License', subject_scope: 'image' });

    const payment = services.payments.get(id)!;
    expect(payment).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
    expect(payment.receipt).toMatchObject({ externalRef: SIGNATURE, finality: 'finalized', testMode: true });
    expect(services.licenses.request(request.licenseRequestId)?.state).toBe('licensed');
    expect(services.licenses.license(body.license_id)?.hcrn).toBe(MIRA);
  });

  it('is idempotent: retrying returns the same license', async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    const first = await json(await token({ payment_id: id, payment_evidence: SIGNATURE }));
    const second = await json(await token({ payment_id: id, payment_evidence: SIGNATURE }));
    expect(second.license_id).toBe(first.license_id);
  });

  it('keeps asking while the transaction is only confirmed or not visible yet', async () => {
    const { id, request } = await startPayment();
    const missing = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(missing.status).toBe(402);
    expect((await json(missing)).payment).toMatchObject({ id, status: 'requires_payment' });

    payOnChain(request, { commitment: 'confirmed' });
    const confirmed = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(confirmed.status).toBe(402);
    expect((await json(confirmed)).payment).toMatchObject({ id, status: 'processing' });
  });

  it('fails a transaction that does not pay the request', async () => {
    const { id, request } = await startPayment();
    payOnChain(request, { underpay: true });
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(response.status).toBe(402);
    const body = await json(response);
    expect(body.payment).toMatchObject({ status: 'failed' });
    expect(body.payment.reason).toMatch(/no matching transfer/);
  });

  it('leaves expiry to the poller when a retry reports no transaction, which looks on devnet first', async () => {
    const { id, request } = await startPayment();
    // Paid at the end of the window; the client retries without saying with which transaction.
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    clock = new Date(deadline + 1_000);
    const response = await token({ payment_id: id });
    expect(response.status).toBe(402);
    expect((await json(response)).payment).toMatchObject({ status: 'requires_payment', accepts: [], reason: expect.stringMatching(/window has closed/) });
    const tx = parsedTransactionFor(request, { signature: SIGNATURE, paidAt: new Date(deadline - 30_000) });
    rpc.finalized.set(SIGNATURE, tx);
    rpc.confirmed.set(SIGNATURE, tx);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)?.status).toBe('succeeded');
  });

  it('reports an unpaid request as expired once the poller has expired it', async () => {
    const { id } = await startPayment();
    clock = new Date(clock.getTime() + 20 * 60_000);
    expect((await json(await token({ payment_id: id }))).payment).toMatchObject({ status: 'requires_payment' });
    await services.paymentService.poll();
    expect((await json(await token({ payment_id: id }))).payment).toMatchObject({ status: 'expired', reason: 'the payment request expired unpaid' });
  });

  it('requires the retry to repeat the same license and resource', async () => {
    const { id } = await startPayment();
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE, scope: 'likeness', resource: 'HCRN-0000-006B-J' });
    expect(response.status).toBe(400);
    expect(await json(response)).toMatchObject({ error: 'invalid_request' });
  });

  it("does not let another client settle someone else's payment", async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE }, OTHER_CLIENT);
    expect(response.status).toBe(400);
    expect(services.payments.get(id)?.status).toBe('requires_payment');
  });

  it('keeps the payment but refuses the license if the declaration was withdrawn meanwhile', async () => {
    const { id, request } = await startPayment();
    const current = new TextDecoder().decode(services.registry.declaration(MIRA)!.content);
    services.registry.publish(current.replace('max-age="7"', 'max-age="7" status="withdrawn"'));
    payOnChain(request);
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(response.status).toBe(403);
    const body = await json(response);
    expect(body).toMatchObject({ error: 'invalid_license', reason_code: 'not_operative', payment: { id, status: 'succeeded' } });
    expect(services.licenses.licenseForRequest(request.licenseRequestId)).toBeUndefined();
  });
});

describe('payment storage', () => {
  it('never accepts one transaction for two payments (replay protection)', async () => {
    const a = await startPayment();
    const b = await startPayment();
    const receipt = { provider: 'solana-usdc-devnet' as const, paymentId: a.id, externalRef: SIGNATURE, amount: a.request.amount, paidAt: clock.toISOString(), finality: 'finalized' as const, testMode: true as const };
    services.payments.markSucceeded(a.id, SIGNATURE, receipt);
    expect(() => services.payments.markSucceeded(b.id, SIGNATURE, { ...receipt, paymentId: b.id })).toThrow();
  });

  it('refuses a transaction that already settled another payment, and stops re-checking it, without failing the payment', async () => {
    const a = await startPayment();
    const b = await startPayment();
    // One transaction that carries the memos of both payments: it can settle only one of them.
    withSecondMemo(payOnChain(a.request), b.request.memo);
    expect((await token({ payment_id: a.id, payment_evidence: SIGNATURE })).status).toBe(200);

    const response = await token({ payment_id: b.id, payment_evidence: SIGNATURE });
    expect(response.status).toBe(400);
    expect((await json(response)).error_description).toMatch(/already settled another payment/);
    // b may still be paid by its own transaction, so it stays open until it expires.
    expect(services.payments.get(b.id)).toMatchObject({ status: 'requires_payment', reportedSignature: undefined });
    expect(services.payments.get(b.id)?.reason).toMatch(/already settled another payment/);

    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${a.request.memo}; [47] ${b.request.memo}`, blockTime: null }];
    let reads = 0;
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      reads++;
      return read(signature, commitment);
    };
    expect(await services.paymentService.poll()).toBe(0);
    expect(reads).toBe(0);
    clock = new Date(clock.getTime() + 20 * 60_000);
    await services.paymentService.poll();
    expect(services.payments.get(b.id)?.status).toBe('expired');
  });

  it("settles a payment with its own transaction when a newer one carrying its memo settled another payment", async () => {
    // The victim pays and reports while the transaction is only confirmed.
    const b = await startPayment();
    const own = parsedTransactionFor(b.request, { signature: OTHER_SIGNATURE, paidAt: new Date(clock.getTime() + 5_000) });
    rpc.confirmed.set(OTHER_SIGNATURE, own);
    expect((await json(await token({ payment_id: b.id, payment_evidence: OTHER_SIGNATURE }))).payment).toMatchObject({ status: 'processing' });

    // Someone else pays for the same offer with a transaction that also carries b's memo.
    const a = await startPayment();
    withSecondMemo(payOnChain(a.request), b.request.memo);
    expect((await token({ payment_id: a.id, payment_evidence: SIGNATURE })).status).toBe(200);

    rpc.finalized.set(OTHER_SIGNATURE, own);
    rpc.history = [
      { signature: SIGNATURE, err: null, memo: `[47] ${a.request.memo}; [47] ${b.request.memo}`, blockTime: null },
      { signature: OTHER_SIGNATURE, err: null, memo: `[47] ${b.request.memo}`, blockTime: null },
    ];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(b.id)).toMatchObject({ status: 'succeeded', externalRef: OTHER_SIGNATURE });
  });

  it('does not replace the transaction a client reported with one the poller found', async () => {
    const b = await startPayment();
    const own = parsedTransactionFor(b.request, { signature: OTHER_SIGNATURE, paidAt: new Date(clock.getTime() + 5_000) });
    rpc.confirmed.set(OTHER_SIGNATURE, own);
    expect((await json(await token({ payment_id: b.id, payment_evidence: OTHER_SIGNATURE }))).payment).toMatchObject({ status: 'processing' });

    // The poller finds another transaction with b's memo, but devnet fails while it is checked.
    payOnChain(b.request);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${b.request.memo}`, blockTime: null }];
    let reads = 0;
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      reads++;
      if (reads === 2) throw new Error('fetch failed');
      return read(signature, commitment);
    };
    expect(await services.paymentService.poll()).toBe(0);
    expect(services.payments.get(b.id)).toMatchObject({ status: 'processing', reportedSignature: OTHER_SIGNATURE });
  });

  it('forgets a reported transaction only while it is still the reported one', async () => {
    const { id } = await startPayment();
    services.payments.update(id, { reportedSignature: OTHER_SIGNATURE });
    services.payments.forgetReported(id, SIGNATURE);
    expect(services.payments.get(id)?.reportedSignature).toBe(OTHER_SIGNATURE);
    services.payments.forgetReported(id, OTHER_SIGNATURE);
    expect(services.payments.get(id)?.reportedSignature).toBeUndefined();
  });

  it('closes a second payment for a license request that another payment already paid', async () => {
    const a = await startPayment();
    const request = services.licenses.request(a.request.licenseRequestId)!;
    const second = await services.paymentService.start(request, PAYER);
    if (second.kind !== 'payment') throw new Error(`expected a payment, got ${second.kind}`);
    payOnChain(a.request);
    expect((await token({ payment_id: a.id, payment_evidence: SIGNATURE })).status).toBe(200);

    const tx = parsedTransactionFor(second.payment.request, { signature: OTHER_SIGNATURE, paidAt: new Date(clock.getTime() + 5_000) });
    rpc.finalized.set(OTHER_SIGNATURE, tx);
    const response = await token({ payment_id: second.payment.id, payment_evidence: OTHER_SIGNATURE });
    expect(response.status).toBe(400);
    expect((await json(response)).error_description).toMatch(/already paid for this license request/);
    // The money arrived, so the transaction stays on record for a refund.
    expect(services.payments.get(second.payment.id)).toMatchObject({ status: 'failed', reportedSignature: OTHER_SIGNATURE });
    expect(services.payments.awaited(new Date(0)).map((p) => p.id)).not.toContain(second.payment.id);
  });

  it('does not report an unexpected storage error as a replay', async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    services.payments.markSucceeded = () => {
      throw new Error('disk I/O error');
    };
    const response = await token({ payment_id: id, payment_evidence: SIGNATURE });
    expect(response.status).toBe(500);
    expect(services.payments.get(id)?.status).toBe('requires_payment');
  });

  it('never moves a succeeded payment to another status or transaction', async () => {
    const { id, request } = await startPayment();
    const receipt = { provider: 'solana-usdc-devnet' as const, paymentId: id, externalRef: SIGNATURE, amount: request.amount, paidAt: clock.toISOString(), finality: 'finalized' as const, testMode: true as const };
    services.payments.markSucceeded(id, SIGNATURE, receipt);
    // A slower check of the same payment that finishes afterwards must not undo the success.
    services.payments.update(id, { status: 'processing', reason: 'confirmed; waiting for finalized commitment' });
    services.payments.markSucceeded(id, OTHER_SIGNATURE, { ...receipt, externalRef: OTHER_SIGNATURE });
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });
});

describe('payment poller (fallback when the client never reports the signature)', () => {
  it('finds the payment on-chain by memo and issues the license', async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    rpc.history = [{ signature: OTHER_SIGNATURE, err: null, memo: '[47] gm1:other', blockTime: null }, { signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)?.status).toBe('succeeded');
    expect(services.licenses.licenseForRequest(request.licenseRequestId)).toBeDefined();
  });

  it('still scans for the memo after the client reported a transaction that never landed', async () => {
    const { id, request } = await startPayment();
    // The wallet's first transaction was dropped; it resent a new one the client never reported.
    expect((await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE })).status).toBe(402);
    expect(services.payments.get(id)?.reportedSignature).toBe(OTHER_SIGNATURE);
    payOnChain(request);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });

  it.each([
    ['a transaction that does not pay', OTHER_SIGNATURE],
    ['something that is no signature', 'not-a-signature'],
  ])('still finds the payment after the client reported %s', async (_, evidence) => {
    const { id, request } = await startPayment();
    const wrong = parsedTransactionFor(request, { signature: OTHER_SIGNATURE, paidAt: new Date(clock.getTime() + 5_000), underpay: true });
    rpc.finalized.set(OTHER_SIGNATURE, wrong);
    expect((await json(await token({ payment_id: id, payment_evidence: evidence }))).payment).toMatchObject({ status: 'failed' });
    expect(await services.paymentService.poll()).toBe(0);
    expect(services.payments.get(id)?.status).toBe('failed');

    payOnChain(request);
    rpc.history = [SIGNATURE, OTHER_SIGNATURE].map((signature) => ({ signature, err: null, memo: `[47] ${request.memo}`, blockTime: null }));
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
    expect(services.licenses.licenseForRequest(request.licenseRequestId)).toBeDefined();
  });

  it('keeps a failed payment failed, for the same reason, until a transaction pays it', async () => {
    const { id, request } = await startPayment();
    const wrong = parsedTransactionFor(request, { signature: OTHER_SIGNATURE, paidAt: new Date(clock.getTime() + 5_000), underpay: true });
    rpc.finalized.set(OTHER_SIGNATURE, wrong);
    const { payment } = await json(await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE }));
    expect(payment.status).toBe('failed');
    const before = services.payments.get(id)!;
    let reads = 0;
    rpc.getTransaction = async () => {
      reads++;
      return null; // a node that lags behind
    };
    const deadline = before.expiresAt.getTime();
    // One that carries the memo is read once a pass, as for an open payment; another one never.
    for (const [listed, expected] of [[true, 2], [false, 0]] as const) {
      reads = 0;
      rpc.history = listed ? [{ signature: OTHER_SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }] : [];
      for (const at of [clock.getTime() + 60_000, deadline + 190_000]) {
        clock = new Date(at);
        await services.paymentService.poll();
      }
      clock = new Date(deadline - 60_000);
      expect(reads).toBe(expected);
      expect(services.payments.get(id)).toMatchObject({ status: 'failed', reason: before.reason });
    }
  });

  it('settles a failed payment with the transaction its client reported while devnet was unavailable', async () => {
    const { id, request } = await startPayment();
    await token({ payment_id: id, payment_evidence: 'not-a-signature' });
    expect(services.payments.get(id)?.status).toBe('failed');
    payOnChain(request);
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async () => {
      throw new Error('429 Too Many Requests');
    };
    expect((await token({ payment_id: id, payment_evidence: SIGNATURE })).status).toBe(402);
    expect(services.payments.get(id)).toMatchObject({ status: 'failed', reportedSignature: SIGNATURE });
    rpc.getTransaction = read;
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });

  it('settles a payment that failed only because the node once answered without the outcome', async () => {
    const { id, request } = await startPayment();
    const tx = payOnChain(request);
    rpc.finalized.set(SIGNATURE, { ...tx, meta: null });
    expect((await json(await token({ payment_id: id, payment_evidence: SIGNATURE }))).payment.status).toBe('failed');
    rpc.finalized.set(SIGNATURE, tx);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });

  it('still finds a payment whose client reported an unseen transaction after the deadline', async () => {
    const { id, request } = await startPayment();
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    clock = new Date(deadline + 121_000);
    expect((await json(await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE }))).payment.status).not.toBe('expired');
    expect(services.payments.get(id)?.status).toBe('requires_payment');
    rpc.finalized.set(SIGNATURE, parsedTransactionFor(request, { signature: SIGNATURE, paidAt: new Date(deadline + 110_000) }));
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });

  it('does not reopen an expired payment for a report of an unseen transaction', async () => {
    const { id } = await startPayment();
    clock = new Date(clock.getTime() + 20 * 60_000);
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('expired');
    await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE });
    expect(services.payments.get(id)?.status).toBe('expired');
  });

  it('stops looking for a failed payment once its window has closed', async () => {
    const { id } = await startPayment();
    await token({ payment_id: id, payment_evidence: 'not-a-signature' });
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    let scans = 0;
    rpc.getSignaturesForAddress = async () => {
      scans++;
      return [];
    };
    clock = new Date(deadline + 3 * 60_000);
    await services.paymentService.poll();
    expect(scans).toBe(1);
    clock = new Date(deadline + 5 * 60_000);
    await services.paymentService.poll();
    expect(scans).toBe(1);
    expect(services.payments.get(id)?.status).toBe('failed');
  });

  it('scans once more before it expires a stale request', async () => {
    const { id, request } = await startPayment();
    payOnChain(request);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    clock = new Date(clock.getTime() + 20 * 60_000);
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)?.status).toBe('succeeded');
  });

  it('reads the recent transactions of each payee account once per pass, however many payments are open', async () => {
    const payments = [await startPayment(), await startPayment(), await startPayment()];
    const last = payments[2]!;
    payOnChain(last.request);
    let scans = 0;
    rpc.getSignaturesForAddress = async () => {
      scans++;
      return [{ signature: SIGNATURE, err: null, memo: `[47] ${last.request.memo}`, blockTime: null }];
    };
    expect(await services.paymentService.poll()).toBe(1);
    expect(scans).toBe(1);
    expect(services.payments.get(last.id)?.status).toBe('succeeded');
  });

  it('reads each payee account once per pass when open payments go to several rights holders', async () => {
    const a = await startPayment();
    await startPayment();
    const c = await startPayment();
    // c pays another rights holder's account.
    const elsewhere = { ...c.request, splits: c.request.splits.map((s, i) => (i === 0 ? { ...s, tokenAccount: OPERATOR } : s)) };
    services.payments.update(c.id, { request: elsewhere });
    const accounts: string[] = [];
    rpc.getSignaturesForAddress = async (account: string) => {
      accounts.push(account);
      return [];
    };
    await services.paymentService.poll();
    expect(accounts.sort()).toEqual([a.request.splits[0]!.tokenAccount, OPERATOR].sort());
  });

  it('expires nothing while the recent transactions of the payee account cannot be read', async () => {
    const { id } = await startPayment();
    rpc.getSignaturesForAddress = async () => {
      throw new Error('429 Too Many Requests');
    };
    clock = new Date(clock.getTime() + 20 * 60_000);
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('requires_payment');
  });

  it('decides expiry by when the payee account was read, not by when a slow pass reached the payment', async () => {
    const a = await startPayment();
    clock = new Date(clock.getTime() + 1_000);
    const b = await startPayment();
    const deadline = services.payments.get(b.id)!.expiresAt.getTime();
    // The account is read a minute after b's deadline, within the grace period; then devnet is
    // slow while a transaction carrying a's memo is checked, and the pass reaches b late.
    clock = new Date(deadline + 60_000);
    rpc.history = [{ signature: OTHER_SIGNATURE, err: null, memo: `[47] ${a.request.memo}`, blockTime: null }];
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      clock = new Date(clock.getTime() + 5 * 60_000);
      return read(signature, commitment);
    };
    await services.paymentService.poll();
    expect(services.payments.get(b.id)?.status).toBe('requires_payment');

    // b's transaction, sent before its deadline, was finalized after that read: the next pass finds it.
    rpc.getTransaction = read;
    const tx = parsedTransactionFor(b.request, { signature: SIGNATURE, paidAt: new Date(deadline - 30_000) });
    rpc.finalized.set(SIGNATURE, tx);
    rpc.confirmed.set(SIGNATURE, tx);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${b.request.memo}`, blockTime: null }];
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(b.id)?.status).toBe('succeeded');
    expect(services.payments.get(a.id)?.status).toBe('expired');
  });

  it('checks a reported transaction the payee account does not show only once, to decide expiry', async () => {
    const { id } = await startPayment();
    // A made-up signature: devnet never shows it.
    expect((await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE })).status).toBe(402);
    let reads = 0;
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      reads++;
      return read(signature, commitment);
    };
    await services.paymentService.poll();
    await services.paymentService.poll();
    expect(reads).toBe(0);
    clock = new Date(clock.getTime() + 20 * 60_000);
    await services.paymentService.poll();
    await services.paymentService.poll();
    expect(reads).toBe(2);
    expect(services.payments.get(id)?.status).toBe('expired');
  });

  it.each([
    ['devnet fails while the transaction found by memo is checked', 2],
    ['devnet fails while the memo match is read', 1],
  ])('does not expire on the reported transaction when %s', async (_label, failingRead) => {
    const { id, request } = await startPayment();
    // The reported transaction was dropped; the wallet resent one the client never reported.
    expect((await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE })).status).toBe(402);
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    const resent = parsedTransactionFor(request, { signature: SIGNATURE, paidAt: new Date(deadline - 30_000) });
    rpc.finalized.set(SIGNATURE, resent);
    rpc.confirmed.set(SIGNATURE, resent);
    rpc.history = [{ signature: SIGNATURE, err: null, memo: `[47] ${request.memo}`, blockTime: null }];
    clock = new Date(deadline + 10 * 60_000);
    let reads = 0;
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      reads++;
      if (reads === failingRead) throw new Error('429 Too Many Requests');
      return read(signature, commitment);
    };
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('requires_payment');
    expect(await services.paymentService.poll()).toBe(1);
    expect(services.payments.get(id)).toMatchObject({ status: 'succeeded', externalRef: SIGNATURE });
  });

  it('leaves a transaction sent at the end of the window time to finalize before it expires the payment', async () => {
    const { id } = await startPayment();
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    // Devnet accepts a payment up to two minutes past the deadline, and finalizing takes a while longer.
    clock = new Date(deadline + 121_000);
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('requires_payment');
    clock = new Date(deadline + 4 * 60_000);
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('expired');
  });

  it('does not bring back a reported transaction after the client reported another one during the check', async () => {
    const { id, request } = await startPayment();
    expect((await token({ payment_id: id, payment_evidence: OTHER_SIGNATURE })).status).toBe(402);
    const deadline = services.payments.get(id)!.expiresAt.getTime();
    // The client's second transaction, sent before the deadline, is confirmed.
    rpc.confirmed.set(SIGNATURE, parsedTransactionFor(request, { signature: SIGNATURE, paidAt: new Date(deadline - 30_000) }));
    clock = new Date(deadline + 4 * 60_000);
    const read = rpc.getTransaction.bind(rpc);
    rpc.getTransaction = async (signature, commitment) => {
      if (signature === OTHER_SIGNATURE) {
        rpc.getTransaction = read;
        expect((await json(await token({ payment_id: id, payment_evidence: SIGNATURE }))).payment).toMatchObject({ status: 'processing' });
      }
      return read(signature, commitment);
    };
    await services.paymentService.poll();
    expect(services.payments.get(id)).toMatchObject({ status: 'processing', reportedSignature: SIGNATURE });
  });

  it('runs one pass at a time', async () => {
    await startPayment();
    let scans = 0;
    rpc.getSignaturesForAddress = async () => {
      scans++;
      await new Promise((resolve) => setTimeout(resolve, 20));
      return [];
    };
    await services.paymentService.poll();
    const single = scans;
    scans = 0;
    await Promise.all([services.paymentService.poll(), services.paymentService.poll(), services.paymentService.poll()]);
    expect(scans).toBe(single);
  });

  it('marks stale unpaid requests as expired', async () => {
    const { id } = await startPayment();
    clock = new Date(clock.getTime() + 20 * 60_000);
    await services.paymentService.poll();
    expect(services.payments.get(id)?.status).toBe('expired');
  });
});

describe('/v1/payments/:id', () => {
  it('reports the status to the client that owns it', async () => {
    const { id } = await startPayment();
    const response = await app.request(`/v1/payments/${id}`, { headers: { authorization: basic() } });
    expect(response.status).toBe(200);
    expect(await json(response)).toMatchObject({ id, status: 'requires_payment' });
    expect((await app.request(`/v1/payments/${id}`, { headers: { authorization: OTHER_CLIENT } })).status).toBe(404);
    expect((await app.request(`/v1/payments/${id}`)).status).toBe(401);
  });

  it('rebuilds the transaction with a fresh blockhash and the same memo', async () => {
    const { id, request } = await startPayment();
    const response = await app.request(`/v1/payments/${id}/transaction`, { method: 'POST', headers: { authorization: basic() } });
    expect(response.status).toBe(200);
    const body = await json(response);
    expect(body.accepts[0].memo).toBe(request.memo);
    expect(body.accepts[0].transaction).not.toBe(request.transaction);
  });

  it('gives no new transaction once the license could no longer be issued, and keeps the payment open', async () => {
    const { id } = await startPayment();
    const current = new TextDecoder().decode(services.registry.declaration(MIRA)!.content);
    services.registry.publish(current.replace('max-age="7"', 'max-age="7" status="withdrawn"'));
    const response = await app.request(`/v1/payments/${id}/transaction`, { method: 'POST', headers: { authorization: basic() } });
    expect(response.status).toBe(403);
    expect(await json(response)).toMatchObject({ error: 'invalid_license', reason_code: 'not_operative' });
    // A transaction already on its way must still be found by the poller.
    expect(services.payments.get(id)?.status).toBe('requires_payment');
  });
});
