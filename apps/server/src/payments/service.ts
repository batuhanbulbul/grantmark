/**
 * The payment step Grantmark adds to OLP: a paid offer gets a payment request, the client pays
 * with its own wallet and retries /olp/token with the transaction signature, and the license is
 * issued once the payment is verified on devnet at finalized commitment. Issuance goes through
 * LicenseService.issue, which re-checks the declaration and the minors rule first.
 *
 * Client callbacks, the poller and retries all settle through the same code path, so repeated
 * or concurrent calls are safe.
 */

import { canonicalLicense } from '@grantmark/hcs';
import {
  isSolanaAddress,
  type PayeeRole,
  type SignatureInfo,
  type SolanaPaymentRequest,
  type SolanaUsdcDevnet,
  type VerificationResult,
} from '@grantmark/payments';
import type { Config } from '../config';
import { newId } from '../ids';
import type { Client } from '../olp/clients';
import type { LicenseRequest, LicenseStore } from '../olp/licenses';
import { resourceHcrn, type LicenseService, type Refusal, type ReasonCode, type TokenForm, type TokenIssued } from '../olp/service';
import { paymentBody } from './body';
import { claimHash, type PayeeStore, type PaymentStore, type StoredPayment } from './store';

/** How long a payment request stays open (also x402's `max_timeout_seconds`). */
export const PAYMENT_TIMEOUT_SECONDS = 600;
/** As long as the provider accepts a block time past the deadline (its GRACE_MS). */
const EXPIRY_GRACE_MS = 120_000;
/**
 * Finalizing takes about 13 s on devnet; the poller waits a minute more before it takes an
 * account read as showing every transaction that could still pay.
 */
const FINALITY_MS = 60_000;

export type StartOutcome =
  | { readonly kind: 'needs_payer'; readonly request: LicenseRequest }
  | { readonly kind: 'unavailable'; readonly description: string }
  | { readonly kind: 'payment'; readonly payment: StoredPayment }
  | Refusal;

export type SettleOutcome =
  | TokenIssued
  | { readonly kind: 'pending'; readonly payment: StoredPayment }
  | (Refusal & { readonly payment?: StoredPayment | undefined });

/** The recent finalized transactions of a payee account, and when they were asked for. */
interface AccountScan {
  readonly at: Date;
  readonly entries: readonly SignatureInfo[];
}

/** Who asks for a check of a transaction, which decides what its outcome may change. */
type CheckBy =
  /** The client reported the transaction: it becomes the reported one. */
  | { readonly by: 'client' }
  /** The poller found it by memo: it settles the payment or changes nothing. */
  | { readonly by: 'memo' }
  /** The poller re-checks the reported transaction; `listed` says the payee account shows it. */
  | { readonly by: 'recheck'; readonly listed: boolean };

const isOpen = (payment: StoredPayment) => payment.status === 'requires_payment' || payment.status === 'processing';

const refuse = (status: 400 | 403, error: Refusal['error'], description: string, reasonCode?: ReasonCode): Refusal => ({
  kind: 'error',
  status,
  error,
  description,
  reasonCode,
});

export class PaymentService {
  private readonly payments: PaymentStore;
  private readonly payees: PayeeStore;
  private readonly licenses: LicenseStore;
  private readonly licensing: LicenseService;
  private readonly provider: SolanaUsdcDevnet;
  private readonly config: Config;
  private readonly now: () => Date;
  private polling = false;

  constructor(deps: {
    payments: PaymentStore;
    payees: PayeeStore;
    licenses: LicenseStore;
    licensing: LicenseService;
    provider: SolanaUsdcDevnet;
    config: Config;
    now: () => Date;
  }) {
    this.payments = deps.payments;
    this.payees = deps.payees;
    this.licenses = deps.licenses;
    this.licensing = deps.licensing;
    this.provider = deps.provider;
    this.config = deps.config;
    this.now = deps.now;
  }

  /**
   * Creates the payment for a paid license request once the payer's wallet is known. A `claim`
   * (a secret the caller keeps) is then needed to settle it, on top of the client credentials.
   */
  async start(request: LicenseRequest, payer: string | undefined, claim?: string): Promise<StartOutcome> {
    if (payer === undefined) return { kind: 'needs_payer', request };
    if (!isSolanaAddress(payer)) return refuse(400, 'invalid_request', 'payer must be a Solana wallet address (devnet)');
    const wallet = this.payees.rightsHolderWallet(request.hcrn);
    if (wallet === undefined) {
      return refuse(403, 'invalid_license', 'no payee wallet is configured for this rights holder yet', 'payment_unavailable');
    }

    const { operatorWallet, operatorFeeBps } = this.config;
    // An operator that is the rights holder takes no fee from itself: two transfers to one
    // account could not be told apart when the payment is verified.
    const feeBps = operatorWallet === undefined || operatorWallet === wallet ? 0 : operatorFeeBps;
    const payees: { role: PayeeRole; wallet: string; bps: number }[] = [
      { role: 'rights_holder', wallet, bps: 10_000 - feeBps },
      ...(operatorWallet !== undefined && feeBps > 0 ? [{ role: 'operator_fee' as const, wallet: operatorWallet, bps: feeBps }] : []),
    ];
    // A transfer from a wallet to itself moves nothing, so such a payment could never be verified.
    if (payees.some((payee) => payee.wallet === payer)) {
      return refuse(400, 'invalid_request', 'this payer wallet receives part of the payment; pay from another wallet');
    }
    const now = this.now();
    const id = newId('pay', now.getTime());
    const expiresAt = new Date(now.getTime() + PAYMENT_TIMEOUT_SECONDS * 1000);
    let paymentRequest: SolanaPaymentRequest;
    try {
      paymentRequest = await this.provider.createPaymentRequest({
        paymentId: id,
        licenseRequestId: request.id,
        amount: request.amount!,
        payer,
        payees,
        terms: {
          hcrn: request.hcrn,
          hcsi: request.hcsi,
          usage: request.usage,
          subject_scope: request.subjectScope,
          ...(request.place === undefined ? {} : { place: request.place }),
          client: request.clientId,
        },
        createdAt: now,
        expiresAt,
      });
    } catch (error) {
      console.error('could not build the payment on devnet', error);
      return { kind: 'unavailable', description: 'Solana devnet is not reachable right now; try again shortly.' };
    }
    const payment = this.payments.create({ id, licenseRequestId: request.id, clientId: request.clientId, request: paymentRequest, expiresAt, claim });
    return { kind: 'payment', payment };
  }

  /** Handles a /olp/token retry that carries `payment_id` (and usually `payment_evidence`). */
  async settle(client: Client, form: TokenForm, claim?: string): Promise<SettleOutcome> {
    const payment = form.payment_id === undefined ? undefined : this.payments.get(form.payment_id);
    const claimed = payment?.claimSha256 === undefined || (claim !== undefined && claimHash(claim) === payment.claimSha256);
    if (payment === undefined || payment.clientId !== client.clientId || !claimed) {
      return refuse(400, 'invalid_request', 'payment_id does not name a payment of this client');
    }
    const request = this.licenses.request(payment.licenseRequestId)!;
    const sameTerms =
      form.license !== undefined &&
      form.resource !== undefined &&
      canonicalLicense(form.license) === request.licenseCanonical &&
      resourceHcrn(form.resource) === request.hcrn;
    if (!sameTerms) {
      return refuse(400, 'invalid_request', 'license and resource must be the ones this payment was requested for');
    }
    return this.settleStored(payment, form.payment_evidence);
  }

  /**
   * The payment with a fresh transaction (new blockhash, same memo), for its owner, while the
   * license could still be issued. A refusal leaves the payment open, so a transaction already
   * on its way is still found and kept on record.
   */
  async refresh(client: Client, id: string): Promise<StoredPayment | Refusal | undefined> {
    const payment = this.owned(client, id);
    if (payment === undefined || payment.status !== 'requires_payment' || this.now() > payment.expiresAt) return undefined;
    const refusal = this.licensing.recheck(payment.licenseRequestId);
    if (refusal !== undefined) return refusal;
    return this.payments.update(id, { request: await this.provider.refreshTransaction(payment.request) });
  }

  /** The payment as its client sees it now (body.ts). */
  describe(payment: StoredPayment) {
    return paymentBody(payment, this.licenses.request(payment.licenseRequestId)!, this.now());
  }

  owned(client: Client, id: string): StoredPayment | undefined {
    const payment = this.payments.get(id);
    return payment?.clientId === client.clientId ? payment : undefined;
  }

  /**
   * Settles payments whose transaction was never reported, by scanning for their memo on devnet,
   * and expires stale ones. A payment that failed with the transaction its client reported is
   * looked for too, until its window has closed. Returns how many licenses were issued. Passes
   * never overlap, so a slow devnet cannot pile them up.
   */
  async poll(): Promise<number> {
    if (this.polling) return 0;
    this.polling = true;
    try {
      let issued = 0;
      // Open payments to one rights holder share a token account: its recent transactions are
      // read once per pass, so the devnet calls grow with payees, not with open payments. A
      // payment whose account could not be read waits for the next pass.
      const scans = new Map<string, Promise<AccountScan | undefined>>();
      for (const payment of this.payments.awaited(new Date(this.now().getTime() - EXPIRY_GRACE_MS - 2 * FINALITY_MS))) {
        const account = this.provider.paymentAccount(payment.request);
        let scan = scans.get(account ?? '');
        if (scan === undefined) {
          scan = this.scan(account);
          scans.set(account ?? '', scan);
        }
        const read = await scan;
        if (read !== undefined && (await this.pollOne(payment, read))) issued++;
      }
      return issued;
    } finally {
      this.polling = false;
    }
  }

  private async scan(account: string | undefined): Promise<AccountScan | undefined> {
    // The time before the read: whatever was finalized by then is in the list.
    const at = this.now();
    if (account === undefined) return { at, entries: [] };
    try {
      return { at, entries: await this.provider.recentPayments(account) };
    } catch {
      return undefined;
    }
  }

  /** Whether a transaction already settled a payment other than this one. */
  private settledElsewhere(payment: StoredPayment, signature: string): boolean {
    const other = this.payments.settledBy(payment.provider, signature);
    return other !== undefined && other.id !== payment.id;
  }

  private async pollOne(payment: StoredPayment, scan: AccountScan): Promise<boolean> {
    // The memo finds the payment whichever transaction carried it: a wallet may resend a
    // transaction after the one the client reported was dropped. A transaction can carry
    // several memos, so one that settled another payment is passed over. The one reported for a
    // failed payment is not: it may have been reported while devnet could not be asked.
    let lookupFailed = false;
    const found = await this.provider
      .findPayment(payment.request, { recent: scan.entries, skip: (signature) => this.settledElsewhere(payment, signature) })
      .catch(() => {
        lookupFailed = true;
        return undefined;
      });
    // The client may have reported a transaction, or a check may have closed the payment, while
    // devnet was asked: each step works from the stored state.
    let current = this.payments.get(payment.id)!;
    const failed = current.status === 'failed';
    if (!isOpen(current) && !failed) return false;
    if (found !== undefined && (failed || found !== current.reportedSignature)) {
      if ((await this.settleStored(current, found, { by: 'memo' })).kind === 'token') return true;
      current = this.payments.get(payment.id)!;
      if (!isOpen(current)) return false;
    }
    // Only a transaction that pays it changes a failed payment.
    if (failed) return false;

    // Past this, every transaction that could pay the request was finalized before the read (among
    // the account's last 100). The payment may expire only after such a read that found nothing
    // and could check every memo match.
    const deadlinePassed = scan.at.getTime() > current.expiresAt.getTime() + EXPIRY_GRACE_MS + FINALITY_MS;
    const completeLook = deadlinePassed && found === undefined && !lookupFailed;
    const reported = current.reportedSignature;
    if (reported !== undefined) {
      // A payment touches the payee account, so the account lists the reported transaction once it
      // is finalized. One it does not list is checked only to decide expiry, so made-up signatures
      // cannot make every pass ask devnet for them.
      const listed = scan.entries.some((entry) => entry.signature === reported);
      if (!listed && !completeLook) return false;
      return (await this.settleStored(current, reported, { by: 'recheck', listed })).kind === 'token';
    }
    if (completeLook) {
      this.payments.update(current.id, { status: 'expired', reason: 'the payment request expired unpaid' });
    }
    return false;
  }

  /**
   * Checks a transaction against the payment and settles it; `check` says who asked, which
   * decides what an unsettled outcome may change (see CheckBy).
   */
  private async settleStored(payment: StoredPayment, evidence: string | undefined, check: CheckBy = { by: 'client' }): Promise<SettleOutcome> {
    if (payment.status === 'succeeded') return this.issue(payment);
    const signature = evidence ?? payment.reportedSignature;
    if (signature === undefined) {
      // A retry alone never expires a payment: it may be paid without the client saying how.
      // Only the poller expires it, after reading the payee account.
      if (!isOpen(payment)) return { kind: 'pending', payment };
      const reason =
        this.now() > payment.expiresAt
          ? 'the payment window has closed and no transaction has been reported; devnet is checked before the request expires'
          : 'no transaction has been reported yet';
      return { kind: 'pending', payment: this.payments.update(payment.id, { reason }) };
    }

    let result: VerificationResult;
    try {
      result = await this.provider.verifyPayment(payment.request, { signature });
    } catch {
      if (check.by === 'memo') return { kind: 'pending', payment: this.payments.get(payment.id)! };
      const reason = 'Solana devnet is unavailable, so the payment could not be checked yet; retry shortly.';
      const reportedSignature = check.by === 'client' ? signature : undefined;
      return { kind: 'pending', payment: this.payments.update(payment.id, { reportedSignature, reason }) };
    }
    if (result.status === 'succeeded' && result.receipt !== undefined) {
      let settled: StoredPayment;
      try {
        settled = this.payments.markSucceeded(payment.id, signature, result.receipt);
      } catch (error) {
        // A unique constraint. If the transaction settled another payment, this payment may
        // still be paid by its own transaction: it stays open until it expires, and the
        // transaction is no longer kept as its reported one, so nothing re-checks it.
        if (this.settledElsewhere(payment, signature)) {
          const reason = 'this transaction has already settled another payment';
          this.payments.forgetReported(payment.id, signature);
          return { ...refuse(400, 'invalid_request', reason), payment: this.payments.update(payment.id, { reason }) };
        }
        // If another payment already paid the license request, this one can never succeed. Its
        // own transaction stays on record for a refund; one found by memo does not replace one
        // the client reported.
        if (this.payments.succeededForRequest(payment.licenseRequestId) !== undefined) {
          const reason = 'another payment has already paid for this license request';
          const keep = check.by === 'memo' && this.payments.get(payment.id)?.reportedSignature !== undefined;
          return {
            ...refuse(400, 'invalid_request', reason),
            payment: this.payments.update(payment.id, { status: 'failed', reportedSignature: keep ? undefined : signature, reason }),
          };
        }
        throw error;
      }
      return this.issue(settled);
    }

    // Not settled. A transaction found by memo says nothing about the one the client reported. A
    // re-check changes nothing once the client has reported another transaction meanwhile, nor
    // when the account lists the transaction but the node does not show it yet.
    const current = this.payments.get(payment.id)!;
    if (
      check.by === 'memo' ||
      (check.by === 'recheck' && (current.reportedSignature !== signature || (check.listed && result.status === 'requires_payment')))
    ) {
      return { kind: 'pending', payment: current };
    }
    const stale = this.now().getTime() > payment.expiresAt.getTime() + EXPIRY_GRACE_MS;
    // A client's report alone never expires a payment: the poller reads the payee account first.
    const expired = stale && (check.by === 'recheck' || current.status === 'expired');
    const status =
      result.status === 'failed' || result.status === 'processing' ? result.status : expired ? 'expired' : 'requires_payment';
    return { kind: 'pending', payment: this.payments.update(payment.id, { status, reportedSignature: signature, reason: result.reason }) };
  }

  private async issue(payment: StoredPayment): Promise<SettleOutcome> {
    const r = payment.request;
    const receiptPayment = {
      provider: r.provider,
      network: r.network,
      asset: r.asset,
      transactionSignature: payment.externalRef!,
      amount: this.licenses.request(payment.licenseRequestId)!.amount!,
      memo: r.memo,
      commitment: r.commitment,
      paidAt: payment.receipt?.paidAt ?? this.now().toISOString(),
    };
    const outcome = await this.licensing.issue(payment.licenseRequestId, receiptPayment);
    // A refusal after payment (e.g. the declaration was withdrawn meanwhile) keeps the payment on
    // record for a refund; on devnet that is a manual step.
    return outcome.kind === 'error' ? { ...outcome, payment } : outcome;
  }
}
