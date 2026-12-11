/**
 * Time-stamp tokens (spec/README.md, "Signing statements", verifier step 5, and "Algorithm
 * transition"). A token is verified against the time-stamping authorities of
 * `Resolvers.timestampTrust`; one that verifies is listed in `VerifyResult.timestamps`, one that
 * does not is left unchecked, and neither makes a record invalid.
 *
 * The tokens are built by tsa-helpers.ts with the test PKI of fixtures/tsa, except those of
 * fixtures/tsa/interop-*, which OpenSSL made (make-interop.sh).
 */
import { constants, createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { checkRecord, LIMITS, verifyRecord } from '../src/index';
import type { Resolvers, VerifyResult } from '../src/index';
import type { VerifiedTimestamp } from '../src/types';
import {
  didKeysOf,
  didResolver,
  digest,
  formatProblems,
  instructionMembers,
  keySetResolver,
  readExample,
  readKeySets,
  signStatement,
  signaturesOf,
  type ConsentRecord,
  type RecordEvent,
} from './helpers';
import {
  algorithmIdentifier,
  attribute,
  authorityKeyIdentifier,
  basicConstraints,
  bitString,
  caExtensions,
  certificate,
  certificateParts,
  contextConstructed,
  DEFAULT_POLICY,
  extendedKeyUsage,
  extension,
  fixtureIssuer,
  fixtureText,
  integer,
  KEY_USAGE,
  keyUsage,
  keyUsageBits,
  madeCa,
  madeTsa,
  makeCertificate,
  makeToken,
  NULL,
  objectIdentifier,
  octetString,
  OID,
  privateKey,
  sequence,
  signatureOctets,
  spkiOf,
  stampRecord,
  subjectKeyIdentifier,
  subjectOf,
  subjectOfCertificate,
  testName,
  tlv,
  trust,
  tsa,
  tsaExtensions,
  withIndefiniteLength,
  withLongerLength,
  type Issuer,
  type TokenAlg,
  type TokenOptions,
  type Tsa,
} from './tsa-helpers';

const AUTHORITY = 'https://authority.example';
const AUTHORITY_KEYS = 'https://authority.example/.well-known/jwks.json';
const LIKENESS = 't-likeness-campaign';

// Signatures of the example, one of each kind.
/** The participant's signature of version 1 (`did` key binding). */
const AGREEMENT = '/agreements/0/signatures/0';
/** The studio's signature of version 2 (`authority_verified` key binding). */
const STUDIO_AGREEMENT = '/agreements/1/signatures/1';
/** The participant's signed narrowing. */
const NARROWING = '/state/events/5/actor_signature';
const ATTESTATION = '/authority_attestation';

const SECOND = 1000;
/** Building and verifying many tokens, or large ones, takes a few seconds. */
const TIMEOUT = { timeout: 60_000 };

const keySets = readKeySets();
const keySet = keySetResolver(keySets);

const RSA = tsa('rsa-tsa');
const EC = tsa('ec-tsa', ['ec-int']);
const ED25519 = tsa('ed25519-tsa');
const ML_DSA_44 = tsa('mldsa44-tsa');
const ML_DSA_65 = tsa('mldsa65-tsa');
const ML_DSA_87 = tsa('mldsa87-tsa');
/** An ML-DSA-65 TSA certified by the ECDSA root. */
const ML_DSA_UNDER_EC = tsa('ec-mldsa-tsa');
/** An ML-DSA-65 TSA under an ML-DSA-65 intermediate that the ECDSA root certified. */
const ML_DSA_UNDER_MIXED = tsa('ec-mldsa-int-tsa', ['ec-mldsa-int']);
/** ECDSA TSAs on P-384 and P-521, and an RSA TSA, under the ECDSA root (P-256). */
const EC384 = tsa('ec384-tsa');
const EC521 = tsa('ec521-tsa');
const RSA_UNDER_EC = tsa('ec-rsa-tsa');

/** Issuers of certificates the tests make: fixture certificates with their keys. */
const RSA_ROOT = fixtureIssuer('rsa-root');
const EC_ROOT = fixtureIssuer('ec-root');
const ML_DSA_ROOT = fixtureIssuer('mldsa-root');

const ROOTS = trust('rsa-root', 'ec-root', 'mldsa-root');

// ---------------------------------------------------------------------------------------
// Helpers

/** A token maker for `stampRecord`: `makeToken` with `options`, base64. */
function by(options: TokenOptions): (octets: Buffer) => string {
  return (octets) => makeToken(octets, options).toString('base64');
}

/** `make`'s bytes as a token maker. */
function bytes(make: (octets: Buffer) => Uint8Array): (octets: Buffer) => string {
  return (octets) => Buffer.from(make(octets)).toString('base64');
}

/**
 * `record` (by default the example) with a token from each maker on the signature it is keyed
 * by, sealed again. The record has no problem: a token never makes one.
 */
function stamped(tokens: Readonly<Record<string, (octets: Buffer) => string>>, record = readExample()): ConsentRecord {
  const result = stampRecord(record, new Map(Object.entries(tokens)));
  const checked = checkRecord(result);
  expect(checked.problems, formatProblems(checked.problems)).toEqual([]);
  return result;
}

function tokenPointers(record: ConsentRecord): string[] {
  return signaturesOf(record)
    .filter(({ signature }) => signature.timestamp_token !== undefined)
    .map(({ at }) => at);
}

/** The invariants of every result, and that each token is either verified or unchecked. */
function expectConsistent(result: VerifyResult, record?: ConsentRecord): void {
  expect(result.valid).toBe(result.problems.length === 0);
  expect(result.complete).toBe(result.valid && result.unchecked.length === 0);
  for (const entry of result.unchecked) {
    expect(typeof entry.reason).toBe('string');
    expect(entry.reason.length).toBeGreaterThan(0);
  }
  if (!result.valid) expect(result.timestamps).toEqual([]);
  const verified = result.timestamps.map((entry) => entry.at);
  const unchecked = result.unchecked.filter((entry) => entry.check.kind === 'timestamp_token').map((entry) => entry.check.at);
  expect(new Set(verified).size, 'a token listed twice').toBe(verified.length);
  for (const at of unchecked) expect(verified, `${at} is both verified and unchecked`).not.toContain(at);
  if (record !== undefined && result.valid) expect([...verified, ...unchecked].sort()).toEqual(tokenPointers(record).sort());
}

/** `verifyRecord` with every key set and DID answer the record needs, and `trusted`. */
async function verify(record: ConsentRecord, trusted?: readonly string[]): Promise<VerifyResult> {
  const resolvers: Resolvers = {
    keySet,
    did: didResolver(didKeysOf(record)),
    ...(trusted === undefined ? {} : { timestampTrust: trusted }),
  };
  const result = await verifyRecord(record, resolvers);
  expectConsistent(result, record);
  return result;
}

function describeUnchecked(result: VerifyResult): string {
  return result.unchecked.map((entry) => `${entry.check.kind} at ${entry.check.at}: ${entry.reason}`).join('\n') || '(nothing unchecked)';
}

/** The token on `at` verified: listed in `timestamps` and not unchecked. */
function verifiedAt(result: VerifyResult, at: string): VerifiedTimestamp {
  const entry = result.timestamps.find((t) => t.at === at);
  expect(entry, `no verified token at ${at}; unchecked:\n${describeUnchecked(result)}`).toBeDefined();
  return entry!;
}

/**
 * The token on `at` not verified: unchecked with a reason, not in `timestamps`, and the record
 * still valid but not complete.
 */
function expectUnchecked(result: VerifyResult, at: string): void {
  expect(result.problems, formatProblems(result.problems)).toEqual([]);
  expect(result.valid).toBe(true);
  expect(result.complete).toBe(false);
  expect(result.timestamps.filter((t) => t.at === at), `the token at ${at} verified`).toEqual([]);
  const entries = result.unchecked.filter((entry) => entry.check.kind === 'timestamp_token' && entry.check.at === at);
  expect(entries).toHaveLength(1);
  expect(entries[0]!.reason.length).toBeGreaterThan(0);
}

/** One token on the attestation, verified against `trusted`. */
async function attestationToken(
  make: (octets: Buffer) => string,
  trusted: readonly string[] | undefined,
): Promise<{ record: ConsentRecord; result: VerifyResult }> {
  const record = stamped({ [ATTESTATION]: make });
  return { record, result: await verify(record, trusted) };
}

/** The example with an `actor_signature` by the authority on its `asset_bound` event. */
function exampleWithSignedBinding(): { record: ConsentRecord; at: string } {
  const record = readExample();
  const k = record.state.events.findIndex((event) => event.type === 'asset_bound');
  const event = record.state.events[k]!;
  expect(event.actor).toBe(AUTHORITY);
  event.actor_signature = signStatement(record, 'event_instruction', digest(instructionMembers(event)), AUTHORITY, event.received_at ?? event.recorded_at);
  return { record, at: `/state/events/${k}/actor_signature` };
}

/** RFC 3339 in UTC, without fractional seconds when they are zero. */
function instant(ms: number): string {
  return new Date(ms).toISOString().replace('.000Z', 'Z');
}

/**
 * The example and `pairs` suspensions of the likeness grant by the authority, each lifted by
 * the next event, from 2026-10-23T00:00:00Z ten seconds apart, after the example's events and
 * before its `as_of`. Each carries the authority's `actor_signature`, made half a second before
 * the event is recorded (R14). The grant is in force again from the last one.
 */
function withSignedSuspensions(pairs: number): ConsentRecord {
  const record = readExample();
  const events = record.state.events;
  let at = Date.parse('2026-10-23T00:00:00Z');
  const push = (type: 'suspended' | 'resumed', refSeq?: number): RecordEvent => {
    const event: RecordEvent = {
      seq: events.length + 1,
      type,
      actor: AUTHORITY,
      channel: 'system',
      recorded_at: instant(at),
      effective_at: instant(at),
      term_ids: [LIKENESS],
      ...(refSeq === undefined ? {} : { ref_seq: refSeq }),
      prev_digest: null,
    };
    event.actor_signature = signStatement(record, 'event_instruction', digest(instructionMembers(event)), AUTHORITY, instant(at - SECOND / 2));
    events.push(event);
    at += 10 * SECOND;
    return event;
  };
  let last: RecordEvent | undefined;
  for (let i = 0; i < pairs; i++) last = push('resumed', push('suspended').seq);
  const states = record.state['term_states'] as { term_id: string; since: string }[];
  const likeness = states.find((state) => state.term_id === LIKENESS);
  if (likeness === undefined || last === undefined) throw new Error('no likeness grant or no pair');
  likeness.since = last.effective_at;
  return record;
}

/** A small deterministic generator (mulberry32), so that a failing case can be run again. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------------------------------
// Tests

describe('a token that verifies', () => {
  it('is reported with its time, algorithm, authority and policy, and the record is complete', async () => {
    const { result } = await attestationToken(by({ tsa: RSA, genTime: '20261027120005Z', policy: '2.999.2.7' }), trust('rsa-root'));
    expect(result.problems, formatProblems(result.problems)).toEqual([]);
    expect(result.timestamps).toEqual([
      {
        at: ATTESTATION,
        time: '2026-10-27T12:00:05.000Z',
        alg: 'RS256',
        chain: ['RS256'],
        quantumResistant: false,
        tsa: subjectOf('rsa-tsa'),
        policy: '2.999.2.7',
      },
    ]);
    expect(result.unchecked, describeUnchecked(result)).toEqual([]);
    expect(result.valid).toBe(true);
    expect(result.complete).toBe(true);
  });

  // ECDSA on the curve of each hash: P-256, P-384, P-521. The certificates' own signatures are
  // those of the root (and ec-int): RS256, ES256 and ML-DSA-65.
  it.each([
    ['RS256', RSA, 'rsa-root', ['RS256'], false],
    ['RS384', RSA, 'rsa-root', ['RS256'], false],
    ['RS512', RSA, 'rsa-root', ['RS256'], false],
    ['ES256', EC, 'ec-root', ['ES256', 'ES256'], false],
    ['ES384', EC384, 'ec-root', ['ES256'], false],
    ['ES512', EC521, 'ec-root', ['ES256'], false],
    ['Ed25519', ED25519, 'rsa-root', ['RS256'], false],
    ['ML-DSA-44', ML_DSA_44, 'mldsa-root', ['ML-DSA-65'], true],
    ['ML-DSA-65', ML_DSA_65, 'mldsa-root', ['ML-DSA-65'], true],
    ['ML-DSA-87', ML_DSA_87, 'mldsa-root', ['ML-DSA-65'], true],
  ] as [TokenAlg, Tsa, string, string[], boolean][])('reports %s', async (alg, authority, root, chain, quantumResistant) => {
    const { result } = await attestationToken(by({ tsa: authority, alg }), trust(root));
    expect(verifiedAt(result, ATTESTATION)).toEqual({
      at: ATTESTATION,
      time: '2026-10-27T12:00:05.000Z',
      alg,
      chain,
      quantumResistant,
      tsa: subjectOf(authority.name),
      policy: DEFAULT_POLICY,
    });
    expect(result.complete).toBe(true);
  });

  it.each(['RS256', 'RS384'] as TokenAlg[])(
    'takes rsaEncryption as the signature algorithm with the hash of digestAlgorithm (%s), as OpenSSL writes it',
    async (alg) => {
      const { result } = await attestationToken(
        by({ tsa: RSA, alg, rsaEncryptionIdentifier: true, digestNullParameters: true, signingTime: '261027120005Z' }),
        trust('rsa-root'),
      );
      expect(verifiedAt(result, ATTESTATION).alg).toBe(alg);
    },
  );

  it('takes NULL parameters in the imprint hash algorithm (RFC 5754 allows them for SHA-2)', async () => {
    const { result } = await attestationToken(by({ tsa: RSA, mutate: { imprintNullParameters: true } }), trust('rsa-root'));
    verifiedAt(result, ATTESTATION);
  });

  it.each([
    ['20261027120005Z', '2026-10-27T12:00:05.000Z'],
    ['20261027120005.5Z', '2026-10-27T12:00:05.500Z'],
    ['20261027120005.25Z', '2026-10-27T12:00:05.250Z'],
    ['20261027120005.123Z', '2026-10-27T12:00:05.123Z'],
    // Beyond milliseconds the fraction is cut, not rounded.
    ['20261027120005.9999Z', '2026-10-27T12:00:05.999Z'],
    ['20261027120005.123456Z', '2026-10-27T12:00:05.123Z'],
    ['20261027120005.0001Z', '2026-10-27T12:00:05.000Z'],
    ['20491231235959.999999Z', '2049-12-31T23:59:59.999Z'],
    ['20550615080910Z', '2055-06-15T08:09:10.000Z'],
  ])('reads genTime %s as %s', async (genTime, time) => {
    const { result } = await attestationToken(by({ tsa: RSA, genTime }), trust('rsa-root'));
    expect(verifiedAt(result, ATTESTATION).time).toBe(time);
  });

  it('takes the optional TSTInfo fields and a signing time attribute', async () => {
    const { result } = await attestationToken(
      by({
        tsa: RSA,
        accuracy: { seconds: 1, millis: 500, micros: 100 },
        ordering: true,
        nonce: 0x0123456789abcdef0123n,
        tsaName: certificateParts(RSA.cert).subject,
        extensions: [extension('2.999.9.1', false, octetString(Buffer.from('a note')))],
        signingTime: '261027120005Z',
        serialNumber: 0x7fffffffffffffffffffffffn,
      }),
      trust('rsa-root'),
    );
    expect(verifiedAt(result, ATTESTATION)).toMatchObject({ alg: 'RS256', time: '2026-10-27T12:00:05.000Z', policy: DEFAULT_POLICY });
  });

  it('takes a serialNumber of 160 bits (RFC 3161 2.4.2)', async () => {
    const { result } = await attestationToken(by({ tsa: RSA, serialNumber: (1n << 159n) + 1n }), trust('rsa-root'));
    verifiedAt(result, ATTESTATION);
  });

  it('takes unsigned attributes after the signature, which it does not need', async () => {
    const note = attribute('2.999.9.3', octetString(Buffer.from('a note the signature does not cover')));
    const { result } = await attestationToken(by({ tsa: RSA, unsignedAttributes: [note] }), trust('rsa-root'));
    verifiedAt(result, ATTESTATION);
  });

  it("takes a tsa field that names the subject of the signer's certificate (RFC 3161 2.4.2)", async () => {
    for (const authority of [RSA, EC]) {
      const { result } = await attestationToken(by({ tsa: authority, tsaName: certificateParts(authority.cert).subject }), ROOTS);
      expect(verifiedAt(result, ATTESTATION).tsa).toBe(subjectOf(authority.name));
    }
  });

  it('takes a signing certificate attribute without issuerSerial, as OpenSSL writes it (RFC 5816)', async () => {
    const { result } = await attestationToken(by({ tsa: RSA, mutate: { signingCertificate: { issuerSerial: false } } }), trust('rsa-root'));
    verifiedAt(result, ATTESTATION);
  });

  it('reports the policy OID in dotted decimal, also with large arcs', async () => {
    const policy = '1.3.6.1.4.1.4146.2.3.4294967296.1';
    const { result } = await attestationToken(by({ tsa: RSA, policy }), trust('rsa-root'));
    expect(verifiedAt(result, ATTESTATION).policy).toBe(policy);
  });
});

describe('the certificate chain', () => {
  it('runs through an intermediate the token carries', async () => {
    const { result } = await attestationToken(by({ tsa: EC }), trust('ec-root'));
    expect(verifiedAt(result, ATTESTATION)).toMatchObject({ alg: 'ES256', tsa: subjectOf('ec-tsa') });
  });

  it('cannot reach the root when the token leaves the intermediate out', async () => {
    const { result } = await attestationToken(by({ tsa: EC, certificates: [EC.cert] }), trust('ec-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('ends at a trusted intermediate', async () => {
    const { result } = await attestationToken(by({ tsa: EC, certificates: [EC.cert] }), trust('ec-int'));
    verifiedAt(result, ATTESTATION);
  });

  it('ends at the trusted TSA certificate itself, which the token need not carry', async () => {
    const withCertificate = await attestationToken(by({ tsa: RSA }), trust('rsa-tsa'));
    verifiedAt(withCertificate.result, ATTESTATION);
    const without = await attestationToken(by({ tsa: RSA, certificates: [] }), trust('rsa-tsa'));
    verifiedAt(without.result, ATTESTATION);
  });

  it("needs the signer's certificate, in the token or trusted", async () => {
    const { result } = await attestationToken(by({ tsa: RSA, certificates: [] }), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('ignores certificates the token carries that the chain does not need', async () => {
    const certificates = [RSA.cert, certificate('unrelated-root'), certificate('ec-int'), certificate('mldsa-root'), certificate('impostor-root')];
    const { result } = await attestationToken(by({ tsa: RSA, certificates }), trust('rsa-root'));
    verifiedAt(result, ATTESTATION);
  });

  it('does not count a token of an authority that no trusted certificate certifies', async () => {
    for (const trusted of [trust('unrelated-root'), trust('ec-root', 'mldsa-root'), trust('ec-tsa')]) {
      const { result } = await attestationToken(by({ tsa: RSA }), trusted);
      expectUnchecked(result, ATTESTATION);
    }
  });

  it('checks each signature in the chain: a TSA under an impostor of the trusted root does not count', async () => {
    // impostor-root has the subject and serial of rsa-root, and another key.
    const impostor = tsa('impostor-tsa');
    const { result } = await attestationToken(by({ tsa: impostor, certificates: [impostor.cert, certificate('impostor-root')] }), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('finds the trusted root among trusted certificates with the same name', async () => {
    for (const trusted of [trust('impostor-root', 'rsa-root'), trust('rsa-root', 'impostor-root')]) {
      const { result } = await attestationToken(by({ tsa: RSA }), trusted);
      verifiedAt(result, ATTESTATION);
    }
  });

  it.each([
    ['without the extended key usage', 'noeku-tsa', []],
    ['whose extended key usage is not critical', 'noncritical-eku-tsa', []],
    ['whose extended key usage holds serverAuth too', 'extra-eku-tsa', []],
    ['under an issuer whose basic constraints say it is no CA', 'notca-tsa', ['notca']],
    ['under a CA whose key usage leaves out keyCertSign', 'nokeycertsign-tsa', ['nokeycertsign-ca']],
    ['under a CA whose key usage is digitalSignature only', 'dsonly-tsa', ['dsonly-ca']],
    ['under an issuer without basic constraints', 'nobc-tsa', ['nobc-ca']],
  ])('does not count a TSA certificate %s', async (_name, name, chain) => {
    const { result } = await attestationToken(by({ tsa: tsa(name, chain) }), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('does not take a trusted certificate that is no CA as the issuer of the TSA', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('notca-tsa', ['notca']) }), trust('notca'));
    expectUnchecked(result, ATTESTATION);
  });
});

describe('the algorithms of the chain (VerifiedTimestamp.chain)', () => {
  it.each([
    ['an RSA TSA under the ECDSA root', RSA_UNDER_EC, 'ec-root', 'RS256', ['ES256'], false],
    ['an ECDSA TSA under an intermediate', EC, 'ec-root', 'ES256', ['ES256', 'ES256'], false],
    ['the same with the intermediate trusted', EC, 'ec-int', 'ES256', ['ES256'], false],
    ['an Ed25519 TSA under the RSA root', ED25519, 'rsa-root', 'Ed25519', ['RS256'], false],
    ['an ML-DSA TSA under the ECDSA root', ML_DSA_UNDER_EC, 'ec-root', 'ML-DSA-65', ['ES256'], false],
    ['an ML-DSA TSA under an ML-DSA intermediate under the ECDSA root', ML_DSA_UNDER_MIXED, 'ec-root', 'ML-DSA-65', ['ML-DSA-65', 'ES256'], false],
    ['the same with the ML-DSA intermediate trusted', ML_DSA_UNDER_MIXED, 'ec-mldsa-int', 'ML-DSA-65', ['ML-DSA-65'], true],
    ['an ML-DSA-44 TSA under the ML-DSA-65 root', ML_DSA_44, 'mldsa-root', 'ML-DSA-44', ['ML-DSA-65'], true],
    ['a trusted RSA TSA', RSA, 'rsa-tsa', 'RS256', [], false],
    ['a trusted ECDSA TSA, though the token carries its intermediate', EC, 'ec-tsa', 'ES256', [], false],
    ['a trusted ML-DSA TSA that the ECDSA root certified', ML_DSA_UNDER_EC, 'ec-mldsa-tsa', 'ML-DSA-65', [], true],
  ] as [string, Tsa, string, TokenAlg, string[], boolean][])('%s', async (_name, authority, anchor, alg, chain, quantumResistant) => {
    const { result } = await attestationToken(by({ tsa: authority }), trust(anchor));
    expect(verifiedAt(result, ATTESTATION)).toEqual({
      at: ATTESTATION,
      time: '2026-10-27T12:00:05.000Z',
      alg,
      chain,
      quantumResistant,
      tsa: subjectOf(authority.name),
      policy: DEFAULT_POLICY,
    });
  });

  // Certificates made here, each signed with the algorithm named: the TSA's straight by a root,
  // or by an intermediate with a key of that kind (fixture keys of other TSAs) under a root.
  it.each([
    ['RS384', () => madeTsa('TSA Signed RS384', RSA.key, { issuer: RSA_ROOT, alg: 'RS384' }), 'rsa-root', 'RS256', ['RS384'], false],
    ['RS512', () => madeTsa('TSA Signed RS512', RSA.key, { issuer: RSA_ROOT, alg: 'RS512' }), 'rsa-root', 'RS256', ['RS512'], false],
    ['ES384', () => under(madeCa('P-384 CA', EC384.key, { issuer: EC_ROOT }), RSA.key), 'ec-root', 'RS256', ['ES384', 'ES256'], false],
    ['ES512', () => under(madeCa('P-521 CA', EC521.key, { issuer: EC_ROOT }), RSA.key), 'ec-root', 'RS256', ['ES512', 'ES256'], false],
    ['Ed25519', () => under(madeCa('Ed25519 CA', ED25519.key, { issuer: RSA_ROOT }), RSA.key), 'rsa-root', 'RS256', ['Ed25519', 'RS256'], false],
    ['ML-DSA-44', () => under(madeCa('ML-DSA-44 CA', ML_DSA_44.key, { issuer: ML_DSA_ROOT }), ML_DSA_65.key), 'mldsa-root', 'ML-DSA-65', ['ML-DSA-44', 'ML-DSA-65'], true],
    ['ML-DSA-87', () => under(madeCa('ML-DSA-87 CA', ML_DSA_87.key, { issuer: ML_DSA_ROOT }), ML_DSA_65.key), 'mldsa-root', 'ML-DSA-65', ['ML-DSA-87', 'ML-DSA-65'], true],
  ] as [string, () => Tsa, string, TokenAlg, string[], boolean][])(
    'names a certificate signature %s as alg does',
    async (_name, make, anchor, alg, chain, quantumResistant) => {
      const authority = make();
      const { result } = await attestationToken(by({ tsa: authority }), trust(anchor));
      expect(verifiedAt(result, ATTESTATION)).toEqual({
        at: ATTESTATION,
        time: '2026-10-27T12:00:05.000Z',
        alg,
        chain,
        quantumResistant,
        tsa: subjectOfCertificate(authority.cert),
        policy: DEFAULT_POLICY,
      });
    },
  );
});

/** A TSA with `key`, certified by `ca` (made here), whose token carries `ca`'s certificate. */
function under(ca: Issuer & { readonly cert: Buffer }, key: KeyObject, options: { readonly alg?: TokenAlg } = {}): Tsa {
  return madeTsa(`TSA under ${subjectOfCertificate(ca.cert).split('CN=')[1]}`, key, { issuer: ca, ...options }, [ca.cert]);
}

describe('path length constraints (RFC 5280 4.2.1.9)', () => {
  const PATHLEN_0 = fixtureIssuer('pathlen0-root');

  it('does not count a TSA under an intermediate of a root with pathlen 0', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('pathlen0-tsa', ['pathlen0-int']) }), trust('pathlen0-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('counts a TSA that a root with pathlen 0 certifies itself', async () => {
    const authority = madeTsa('TSA under pathlen 0', EC.key, { issuer: PATHLEN_0 });
    const { result } = await attestationToken(by({ tsa: authority }), trust('pathlen0-root'));
    expect(verifiedAt(result, ATTESTATION).chain).toEqual(['ES256']);
  });

  it('counts a TSA under one intermediate of a root with pathlen 1', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('pathlen1-tsa', ['pathlen1-int']) }), trust('pathlen1-root'));
    expect(verifiedAt(result, ATTESTATION).chain).toEqual(['ES256', 'ES256']);
  });

  it('does not count a TSA under two intermediates of a root with pathlen 1', async () => {
    const authority = tsa('pathlen1-int2-tsa', ['pathlen1-int2', 'pathlen1-int']);
    const { result } = await attestationToken(by({ tsa: authority }), trust('pathlen1-root'));
    expectUnchecked(result, ATTESTATION);
    // Below the first intermediate, which has no constraint of its own, the path is fine.
    const fromIntermediate = await attestationToken(by({ tsa: authority }), trust('pathlen1-int'));
    expect(verifiedAt(fromIntermediate.result, ATTESTATION).chain).toEqual(['ES256', 'ES256']);
  });

  it("holds an intermediate to its own pathlen 0 (ec-int's)", async () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const belowIntermediate = madeCa('CA under ec-int', key, { issuer: fixtureIssuer('ec-int') });
    const barred = madeTsa('TSA under CA under ec-int', RSA.key, { issuer: belowIntermediate }, [belowIntermediate.cert, certificate('ec-int')]);
    expectUnchecked((await attestationToken(by({ tsa: barred }), trust('ec-root'))).result, ATTESTATION);
    // The same CA and TSA straight under the root.
    const belowRoot = madeCa('CA under ec-root', key, { issuer: EC_ROOT });
    const allowed = madeTsa('TSA under CA under ec-root', RSA.key, { issuer: belowRoot }, [belowRoot.cert]);
    verifiedAt((await attestationToken(by({ tsa: allowed }), trust('ec-root'))).result, ATTESTATION);
  });

  it('does not count a self-issued certificate, such as one for a new key of the root', async () => {
    const [oldKey, newKey, key] = Array.from({ length: 3 }, () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey) as [KeyObject, KeyObject, KeyObject];
    const subject = testName('Root with a new key');
    const root = { name: subject, key: oldKey, spki: spkiOf(oldKey) };
    const counts = async (pathLength: number, intermediates: 1 | 2) => {
      const anchor = madeCa('Root with a new key', oldKey, { issuer: root, pathLength });
      const rollover = madeCa('Root with a new key', newKey, { issuer: root });
      const first = madeCa('CA under the new key', key, { issuer: rollover });
      const last = intermediates === 1 ? first : madeCa('Second CA under the new key', EC.key, { issuer: first });
      const chain = [rollover.cert, first.cert, ...(last === first ? [] : [last.cert])];
      const { result } = await attestationToken(by({ tsa: madeTsa('TSA under the new key', RSA.key, { issuer: last }, chain) }), [anchor.cert.toString('base64')]);
      return result.timestamps.some((entry) => entry.at === ATTESTATION);
    };
    expect(await counts(1, 1)).toBe(true);
    expect(await counts(0, 1)).toBe(false);
    expect(await counts(1, 2)).toBe(false);
    expect(await counts(2, 2)).toBe(true);
  });

  it.each([
    ['first', 0x21n, 1n << 120n],
    ['last', 1n << 120n, 0x21n],
  ])('takes the chain that keeps to the constraints when another one, tried %s, breaks them', async (_place, barredSerial, allowedSerial) => {
    // One CA key with two certificates: under an intermediate with pathlen 0, and under the root.
    // A token's certificates are in DER order, the shorter first, so the serials set the order.
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const barred = madeCa('CA with two certificates', key, { issuer: fixtureIssuer('ec-int'), serial: barredSerial });
    const allowed = madeCa('CA with two certificates', key, { issuer: EC_ROOT, serial: allowedSerial });
    expect(barred.cert.length < allowed.cert.length).toBe(barredSerial < allowedSerial);
    const token = (...chain: Buffer[]) => attestationToken(by({ tsa: madeTsa('TSA under a CA with two certificates', RSA.key, { issuer: allowed }, chain) }), trust('ec-root'));
    const int = certificate('ec-int');
    expectUnchecked((await token(barred.cert, int)).result, ATTESTATION);
    verifiedAt((await token(allowed.cert)).result, ATTESTATION);
    verifiedAt((await token(barred.cert, allowed.cert, int)).result, ATTESTATION);
  });
});

describe('a signer named by its key identifier (RFC 5652 5.3)', () => {
  const byKey = (options: TokenOptions): TokenOptions => ({ ...options, mutate: { ...options.mutate, sidKeyIdentifier: true } });

  it('verifies', async () => {
    const { result } = await attestationToken(by(byKey({ tsa: RSA })), ROOTS);
    expect(verifiedAt(result, ATTESTATION).alg).toBe('RS256');
  });

  it('is the certificate that the signing certificate attribute names, when two have its key', async () => {
    const before = madeTsa('Renewed TSA', EC.key, { issuer: EC_ROOT, notAfter: '20270101000000Z' });
    const after = madeTsa('Renewed TSA', EC.key, { issuer: EC_ROOT, notBefore: '20260101000000Z' });
    for (const [tsaOf, other] of [[before, after], [after, before]] as const) {
      for (const certificates of [[tsaOf.cert, other.cert], [other.cert, tsaOf.cert]]) {
        const { result } = await attestationToken(by(byKey({ tsa: tsaOf, certificates })), trust('ec-root'));
        verifiedAt(result, ATTESTATION);
      }
      // The other one is trusted itself, and is found first.
      const { result } = await attestationToken(by(byKey({ tsa: tsaOf })), [other.cert.toString('base64'), ...trust('ec-root')]);
      verifiedAt(result, ATTESTATION);
    }
  });

  it('is the named certificate also when the other one would be valid at the time and it is not', async () => {
    const expired = madeTsa('Renewed TSA', EC.key, { issuer: EC_ROOT, notAfter: '20260101000000Z' });
    const renewed = madeTsa('Renewed TSA', EC.key, { issuer: EC_ROOT, notBefore: '20260101000000Z' });
    const { result } = await attestationToken(by(byKey({ tsa: expired, certificates: [expired.cert, renewed.cert] })), trust('ec-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('does not count when the attribute names neither certificate', async () => {
    const other = madeTsa('Another certificate of the key', EC.key, { issuer: EC_ROOT });
    const { result } = await attestationToken(
      by(byKey({ tsa: EC, certificates: [EC.cert, ...EC.chain, other.cert], mutate: { signingCertificate: { of: certificate('rsa-tsa') } } })),
      ROOTS,
    );
    expectUnchecked(result, ATTESTATION);
  });
});

describe('the extensions of the certificates', () => {
  /** A TSA certificate under the RSA root with the RSA TSA's key and these extensions. */
  function tsaWith(name: string, extensions: (spki: Buffer) => Buffer[]): Tsa {
    return madeTsa(name, RSA.key, { issuer: RSA_ROOT, extensions: extensions(spkiOf(RSA.key)) });
  }

  async function counts(authority: Tsa, anchor = 'rsa-root'): Promise<boolean> {
    const { result } = await attestationToken(by({ tsa: authority }), trust(anchor));
    if (result.timestamps.some((t) => t.at === ATTESTATION)) return true;
    expectUnchecked(result, ATTESTATION);
    return false;
  }

  it('counts a TSA certificate made here as make-pki.sh makes one', async () => {
    expect(await counts(tsaWith('Plain TSA', (spki) => tsaExtensions(spki, RSA_ROOT)))).toBe(true);
  });

  const OTHERS: [string, string, Buffer][] = [
    ['certificate policies', OID.certificatePolicies, sequence(sequence(objectIdentifier('2.999.3.1')))],
    ['subject alternative name', OID.subjectAltName, sequence(tlv(0x82, Buffer.from('tsa.example')))],
    ['CRL distribution points', OID.crlDistributionPoints, sequence(sequence(contextConstructed(0, contextConstructed(0, tlv(0x86, Buffer.from('http://crl.example/ca.crl'))))))],
    ['authority information access', OID.authorityInfoAccess, sequence(sequence(objectIdentifier('1.3.6.1.5.5.7.48.1'), tlv(0x86, Buffer.from('http://ocsp.example'))))],
    ['an extension it does not know', '2.999.9.2', octetString(Buffer.from('unknown'))],
  ];

  it.each(OTHERS)('does not use a TSA certificate with a critical %s, and uses it when it is not critical', async (name, oid, value) => {
    expect(await counts(tsaWith(`TSA with Critical ${name}`, (spki) => tsaExtensions(spki, RSA_ROOT, extension(oid, true, value))))).toBe(false);
    expect(await counts(tsaWith(`TSA with ${name}`, (spki) => tsaExtensions(spki, RSA_ROOT, extension(oid, false, value))))).toBe(true);
  });

  it('does not use the TSA certificate with a critical certificate policies extension that OpenSSL made', async () => {
    expect(await counts(tsa('critical-policies-tsa'))).toBe(false);
  });

  it('does not use a TSA certificate with a critical authority key identifier', async () => {
    const extensions = (spki: Buffer) => [
      ...tsaExtensions(spki, RSA_ROOT).slice(0, 4),
      authorityKeyIdentifier(RSA_ROOT.spki, true),
    ];
    expect(await counts(tsaWith('TSA with Critical Authority Key Identifier', extensions))).toBe(false);
  });

  it('uses a TSA certificate with a critical subject key identifier, an extension it may know', async () => {
    const extensions = (spki: Buffer) => [...tsaExtensions(spki, RSA_ROOT).slice(0, 3), subjectKeyIdentifier(spki, true), authorityKeyIdentifier(RSA_ROOT.spki)];
    expect(await counts(tsaWith('TSA with Critical Subject Key Identifier', extensions))).toBe(true);
  });

  it('does not use an intermediate with critical name constraints, and uses it when they are not critical', async () => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const constraints = (critical: boolean) => extension(OID.nameConstraints, critical, sequence(contextConstructed(0, sequence(tlv(0x82, Buffer.from('example'))))));
    for (const critical of [true, false]) {
      const ca = madeCa(`CA with Name Constraints ${critical}`, key, {
        issuer: EC_ROOT,
        extensions: caExtensions(spkiOf(key), EC_ROOT, undefined, constraints(critical)),
      });
      expect(await counts(under(ca, RSA.key), 'ec-root'), `critical ${critical}`).toBe(!critical);
    }
  });

  // A key usage BIT STRING: unused bits, then content. digitalSignature is the first bit,
  // nonRepudiation the second; DER drops trailing zero bits.
  it.each([
    ['03 02 06 C0', 'digitalSignature and nonRepudiation', true],
    ['03 02 07 80', 'digitalSignature only', true],
    ['03 02 06 40', 'nonRepudiation only', true],
    ['03 02 05 20', 'keyEncipherment only', false],
    ['03 02 06 C1', 'a padding bit set', false],
    ['03 02 07 C0', 'nonRepudiation in the padding', false],
    ['03 02 07 40', 'only a padding bit set', false],
    ['03 02 08 C0', 'eight unused bits', false],
  ])("uses a TSA certificate whose key usage is %s (%s): %s", async (hex, _name, used) => {
    const bits = Buffer.from(hex.replace(/ /g, ''), 'hex');
    const extensions = (spki: Buffer) => tsaExtensions(spki, RSA_ROOT).map((ext, i) => (i === 1 ? keyUsage(bits) : ext));
    expect(await counts(tsaWith(`TSA with Key Usage ${hex}`, extensions))).toBe(used);
  });

  it.each([
    ['03 02 01 06', 'keyCertSign and cRLSign', true],
    ['03 02 01 07', 'a padding bit set', false],
    ['03 02 09 06', 'nine unused bits', false],
  ])("uses an intermediate whose key usage is %s (%s): %s", async (hex, _name, used) => {
    const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
    const bits = Buffer.from(hex.replace(/ /g, ''), 'hex');
    const ca = madeCa(`CA with Key Usage ${hex}`, key, {
      issuer: EC_ROOT,
      extensions: caExtensions(spkiOf(key), EC_ROOT).map((ext, i) => (i === 1 ? keyUsage(bits) : ext)),
    });
    expect(await counts(under(ca, RSA.key), 'ec-root')).toBe(used);
  });

  it('checks the key usage the test makes as make-pki.sh writes it', () => {
    expect(keyUsageBits(KEY_USAGE.digitalSignature, KEY_USAGE.nonRepudiation)).toEqual(Buffer.from('030206c0', 'hex'));
    expect(keyUsageBits(KEY_USAGE.keyCertSign, KEY_USAGE.cRLSign)).toEqual(Buffer.from('03020106', 'hex'));
    expect(bitString(Buffer.from([0x80]), 7)).toEqual(Buffer.from('03020780', 'hex'));
    // The key usage of the openssl-made TSA and root, for comparison.
    const der = (name: string) => certificate(name).toString('hex');
    expect(der('rsa-tsa')).toContain('0603551d0f0101ff04040302' + '06c0');
    expect(der('rsa-root')).toContain('0603551d0f0101ff04040302' + '0106');
  });

  it('checks that an extension made here is one OpenSSL would write', () => {
    // basicConstraints CA:FALSE critical, as in rsa-tsa.
    expect(certificate('rsa-tsa').toString('hex')).toContain(basicConstraints(false).toString('hex'));
    expect(certificate('rsa-tsa').toString('hex')).toContain(extendedKeyUsage(true, OID.timeStamping).toString('hex'));
    expect(certificate('rsa-tsa').toString('hex')).toContain(subjectKeyIdentifier(spkiOf(RSA.key)).toString('hex'));
  });
});

describe('the signatures of the chain', () => {
  it.each([
    ['sha1WithRSAEncryption', RSA_ROOT, 'rsa-root', algorithmIdentifier(OID.sha1WithRSAEncryption, true), (input: Buffer, key: KeyObject) => sign('sha1', input, key)],
    ['ecdsa-with-SHA1', EC_ROOT, 'ec-root', algorithmIdentifier(OID.ecdsaWithSha1), (input: Buffer, key: KeyObject) => sign('sha1', input, key)],
  ] as [string, Issuer, string, Buffer, (input: Buffer, key: KeyObject) => Buffer][])(
    'does not count a TSA certificate signed with %s, nor a TSA under an intermediate signed so',
    async (name, root, anchor, identifier, signWith) => {
      const signature = { algorithmIdentifier: identifier, sign: signWith };
      const direct = madeTsa(`TSA Signed ${name}`, RSA.key, { issuer: root, signature });
      expectUnchecked((await attestationToken(by({ tsa: direct }), trust(anchor))).result, ATTESTATION);
      const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
      const ca = madeCa(`CA Signed ${name}`, key, { issuer: root, signature });
      expectUnchecked((await attestationToken(by({ tsa: under(ca, RSA.key) }), trust(anchor))).result, ATTESTATION);
      // The same, signed with SHA-256.
      const control = madeTsa(`TSA Signed with SHA-256 by ${name} root`, RSA.key, { issuer: root });
      verifiedAt((await attestationToken(by({ tsa: control }), trust(anchor))).result, ATTESTATION);
    },
  );

  it('does not count a TSA under an intermediate that a P-256 key signed with SHA-384 (OpenSSL made it)', async () => {
    const authority = tsa('ec-sha384-int-tsa', ['ec-sha384-int']);
    expectUnchecked((await attestationToken(by({ tsa: authority }), trust('ec-root'))).result, ATTESTATION);
    // The link below it is fine: trusting the intermediate itself, the token counts.
    const trusted = await attestationToken(by({ tsa: authority }), trust('ec-sha384-int'));
    expect(verifiedAt(trusted.result, ATTESTATION).chain).toEqual(['ES256']);
  });

  it.each([
    ['ES384', 'P-256 with SHA-384'],
    ['ES512', 'P-256 with SHA-512'],
  ] as [TokenAlg, string][])('does not count a TSA certificate signed %s by the P-256 root (%s)', async (alg) => {
    const authority = madeTsa(`TSA Signed ${alg} by P-256`, RSA.key, { issuer: EC_ROOT, alg });
    expectUnchecked((await attestationToken(by({ tsa: authority }), trust('ec-root'))).result, ATTESTATION);
  });

  it.each([
    ['ES256', 'P-384 with SHA-256'],
    ['ES512', 'P-384 with SHA-512'],
  ] as [TokenAlg, string][])('does not count a TSA certificate signed %s by a P-384 intermediate (%s)', async (alg) => {
    const ca = madeCa('P-384 CA', EC384.key, { issuer: EC_ROOT });
    expectUnchecked((await attestationToken(by({ tsa: under(ca, RSA.key, { alg }) }), trust('ec-root'))).result, ATTESTATION);
  });

  // R7: an RSA public exponent e is odd with 2^16 < e < 2^31. rsa-tsa has 65537.
  it.each([
    ['3', 'e3-tsa', false],
    ['65535 (2^16 - 1)', 'e65535-tsa', false],
    ['65537 (2^16 + 1)', 'rsa-tsa', true],
    ['2147483647 (2^31 - 1)', 'e2147483647-tsa', true],
    ['2147483649 (2^31 + 1)', 'e2147483649-tsa', false],
    ['2^3004 + 1, on a 3,072-bit key', 'huge-exponent-tsa', false],
  ])('counts an RSA TSA key with public exponent %s: %s', async (_name, name, counts) => {
    const { result } = await attestationToken(by({ tsa: tsa(name) }), trust('rsa-root'));
    if (counts) expect(verifiedAt(result, ATTESTATION).alg).toBe('RS256');
    else expectUnchecked(result, ATTESTATION);
  });

  // Step 5: RSA keys of 2,048 to 4,096 bits. rsa-tsa has 2,048.
  const SIZES: [string, string, boolean][] = [
    ['1,024', 'rsa1024-tsa', false],
    ['2,048', 'rsa-tsa', true],
    ['4,096', 'rsa4096-tsa', true],
    ['8,192', 'rsa8192-tsa', false],
  ];

  it.each(SIZES)('counts an RSA TSA key of %s bits: %s', TIMEOUT, async (_bits, name, counts) => {
    const { result } = await attestationToken(by({ tsa: tsa(name) }), trust('rsa-root'));
    if (counts) expect(verifiedAt(result, ATTESTATION).alg).toBe('RS256');
    else expectUnchecked(result, ATTESTATION);
  });

  it.each(SIZES)('counts a TSA under an RSA intermediate with a key of %s bits: %s', TIMEOUT, async (_bits, name, counts) => {
    const ca = madeCa(`CA with the Key of ${name}`, privateKey(name), { issuer: RSA_ROOT });
    const { result } = await attestationToken(by({ tsa: under(ca, EC.key) }), trust('rsa-root'));
    if (counts) expect(verifiedAt(result, ATTESTATION).chain).toEqual(['RS256', 'RS256']);
    else expectUnchecked(result, ATTESTATION);
  });

  it('does not count an RSA TSA key with a huge public exponent, though its certificate is trusted', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('huge-exponent-tsa') }), trust('huge-exponent-tsa'));
    expectUnchecked(result, ATTESTATION);
  });

  it('does not count a TSA under an RSA intermediate whose public exponent R7 does not allow', async () => {
    const huge = tsa('huge-exponent-ca-tsa', ['huge-exponent-ca']);
    expectUnchecked((await attestationToken(by({ tsa: huge }), trust('rsa-root'))).result, ATTESTATION);
    for (const [name, counts] of [['e3-tsa', false], ['e2147483649-tsa', false], ['e2147483647-tsa', true]] as const) {
      const ca = madeCa(`CA with the Key of ${name}`, privateKey(name), { issuer: RSA_ROOT });
      const { result } = await attestationToken(by({ tsa: under(ca, EC.key) }), trust('rsa-root'));
      if (counts) expect(verifiedAt(result, ATTESTATION).chain, name).toEqual(['RS256', 'RS256']);
      else expectUnchecked(result, ATTESTATION);
    }
  });
});

describe('validity at genTime', () => {
  it('counts a token made while its certificate was valid, though it has expired since', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('expired-tsa'), genTime: '20200601120000Z' }), trust('rsa-root'));
    expect(verifiedAt(result, ATTESTATION).time).toBe('2020-06-01T12:00:00.000Z');
  });

  it('does not count a token made after its certificate expired', async () => {
    const { result } = await attestationToken(by({ tsa: tsa('expired-tsa') }), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
  });

  it('does not count a token made before its chain was valid, though it is valid today', async () => {
    const { result } = await attestationToken(by({ tsa: RSA, genTime: '20191231235959Z' }), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
  });

  // The chain is valid from 2020-01-01T00:00:00Z through 2060-01-01T00:00:00Z, both included
  // (RFC 5280 4.1.2.5).
  it.each([
    ['20200101000000Z', true],
    ['20591231235959.999Z', true],
    ['20600101000000Z', true],
    ['20600101000000.001Z', false],
    ['20600101000001Z', false],
    ['20191231235959.999Z', false],
  ])('at the bounds of validity: genTime %s counts: %s', async (genTime, counts) => {
    const { result } = await attestationToken(by({ tsa: RSA, genTime }), trust('rsa-root'));
    if (counts) verifiedAt(result, ATTESTATION);
    else expectUnchecked(result, ATTESTATION);
  });

  it("checks the trust anchor's own validity at genTime", async () => {
    // short-root is valid from 2020 to 2030, short-tsa under it from 2020 to 2060.
    const shortTsa = tsa('short-tsa');
    const before = await attestationToken(by({ tsa: shortTsa, genTime: '20261027120005Z' }), trust('short-root'));
    verifiedAt(before.result, ATTESTATION);
    const after = await attestationToken(by({ tsa: shortTsa, genTime: '20310101000000Z' }), trust('short-root'));
    expectUnchecked(after.result, ATTESTATION);
  });
});

describe('quantum resistance (spec/README.md, "Algorithm transition")', () => {
  it.each([
    ['an ML-DSA token under an ML-DSA root', ML_DSA_65, 'mldsa-root', true],
    ['an ML-DSA token whose certificate the ECDSA root signed', ML_DSA_UNDER_EC, 'ec-root', false],
    ['the same token with its own TSA certificate as the anchor', ML_DSA_UNDER_EC, 'ec-mldsa-tsa', true],
    ['an ML-DSA token under an ML-DSA intermediate that the ECDSA root signed', ML_DSA_UNDER_MIXED, 'ec-root', false],
    ['the same token with the ML-DSA intermediate as the anchor', ML_DSA_UNDER_MIXED, 'ec-mldsa-int', true],
    ['an RSA token', RSA, 'rsa-root', false],
    ['an Ed25519 token', ED25519, 'rsa-root', false],
  ] as [string, Tsa, string, boolean][])('%s: quantum-resistant %s', async (_name, authority, anchor, quantumResistant) => {
    const { result } = await attestationToken(by({ tsa: authority }), trust(anchor));
    expect(verifiedAt(result, ATTESTATION).quantumResistant).toBe(quantumResistant);
  });
});

/** The RSA TSA's key, and others, signing as algorithms the profile does not list. */
const UNSUPPORTED: [string, TokenOptions][] = [
  [
    'RSASSA-PSS',
    {
      tsa: RSA,
      mutate: {
        signature: {
          algorithmIdentifier: sequence(
            objectIdentifier(OID.rsassaPss),
            sequence(
              contextConstructed(0, algorithmIdentifier(OID.sha256)),
              contextConstructed(1, sequence(objectIdentifier(OID.mgf1), algorithmIdentifier(OID.sha256))),
              contextConstructed(2, integer(32n)),
            ),
          ),
          digest: 'sha256',
          sign: (input: Buffer, key: KeyObject) => sign('sha256', input, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }),
        },
      },
    },
  ],
  [
    'sha1WithRSAEncryption',
    {
      tsa: RSA,
      mutate: {
        signature: {
          algorithmIdentifier: algorithmIdentifier(OID.sha1WithRSAEncryption, true),
          digest: 'sha1',
          sign: (input: Buffer, key: KeyObject) => sign('sha1', input, key),
        },
      },
    },
  ],
  [
    'ecdsa-with-SHA1',
    {
      tsa: EC,
      mutate: {
        signature: { algorithmIdentifier: algorithmIdentifier(OID.ecdsaWithSha1), digest: 'sha1', sign: (input: Buffer, key: KeyObject) => sign('sha1', input, key) },
      },
    },
  ],
  [
    'an unknown algorithm',
    {
      tsa: RSA,
      mutate: {
        signature: { algorithmIdentifier: algorithmIdentifier('2.999.9.9'), digest: 'sha256', sign: (input: Buffer, key: KeyObject) => sign('sha256', input, key) },
      },
    },
  ],
  [
    'ECDSA named for an RSA key',
    {
      tsa: RSA,
      mutate: {
        signature: { algorithmIdentifier: algorithmIdentifier(OID.ecdsaWithSha256), digest: 'sha256', sign: (input: Buffer, key: KeyObject) => sign('sha256', input, key) },
      },
    },
  ],
];

describe('a token that does not count', () => {
  const ALL = trust('rsa-root', 'ec-root', 'mldsa-root');
  const NOTE = attribute('2.999.9.3', octetString(Buffer.from('a note')));
  const TSA_FIELD = contextConstructed(0, contextConstructed(4, certificateParts(RSA.cert).subject));

  const cases: [string, TokenOptions][] = [
    // The message imprint.
    ['its imprint is SHA-384 of the signature', { tsa: RSA, mutate: { imprintHash: 'sha384' } }],
    ['its imprint is SHA-512 of the signature', { tsa: RSA, mutate: { imprintHash: 'sha512' } }],
    ['its imprint is SHA-1 of the signature', { tsa: RSA, mutate: { imprintHash: 'sha1' } }],
    ['its imprint is SHA-256 of other octets', { tsa: RSA, mutate: { hashedMessage: createHash('sha256').update('other octets').digest() } }],
    // The content.
    ['its eContentType is id-data, as is its content type attribute', { tsa: RSA, mutate: { eContentType: OID.data } }],
    ['it has no eContent', { tsa: RSA, mutate: { detached: true } }],
    // The signed attributes.
    ['it has no signed attributes', { tsa: RSA, mutate: { noSignedAttributes: true } }],
    ['its content type attribute is missing', { tsa: RSA, mutate: { contentTypeAttribute: null } }],
    ['its content type attribute is id-data', { tsa: RSA, mutate: { contentTypeAttribute: OID.data } }],
    ['its message digest attribute is missing', { tsa: RSA, mutate: { messageDigest: null } }],
    ['its message digest attribute is of other octets', { tsa: RSA, mutate: { messageDigest: createHash('sha256').update('other octets').digest() } }],
    ['its signing certificate attribute is missing', { tsa: RSA, mutate: { signingCertificate: null } }],
    ['its signing certificate attribute names the root', { tsa: RSA, mutate: { signingCertificate: { of: certificate('rsa-root') } } }],
    ['its signing certificate attribute has another hash', { tsa: RSA, mutate: { signingCertificate: { certHash: Buffer.alloc(32, 7) } } }],
    [
      "its signing certificate attribute's issuerSerial has another serial",
      { tsa: RSA, mutate: { signingCertificate: { issuerSerial: { serial: integer(0x0103n) } } } },
    ],
    ['an element follows issuerSerial in its signing certificate attribute', { tsa: RSA, mutate: { signingCertificate: { trailer: NULL } } }],
    [
      'an element follows issuerSerial in its signing certificate attribute, which names its hash',
      { tsa: RSA, mutate: { signingCertificate: { hash: 'sha512', trailer: NULL } } },
    ],
    // RFC 3161 2.4.2: the optional elements of TSTInfo come once each and in order.
    ['it gives its tsa field twice', { tsa: RSA, tsaName: certificateParts(RSA.cert).subject, mutate: { tstInfoTrailer: [TSA_FIELD] } }],
    ['it gives its nonce twice', { tsa: RSA, nonce: 1n, mutate: { tstInfoTrailer: [integer(1n)] } }],
    ['its nonce comes after its tsa field', { tsa: RSA, tsaName: certificateParts(RSA.cert).subject, mutate: { tstInfoTrailer: [integer(1n)] } }],
    // The signer and its signature.
    ['its signature is corrupt (RS256)', { tsa: RSA, mutate: { corruptSignature: true } }],
    ['its signature is corrupt (ES256)', { tsa: EC, mutate: { corruptSignature: true } }],
    ['its signature is corrupt (Ed25519)', { tsa: ED25519, mutate: { corruptSignature: true } }],
    ['its signature is corrupt (ML-DSA-65)', { tsa: ML_DSA_65, mutate: { corruptSignature: true } }],
    ["another key signed it, the root's", { tsa: RSA, mutate: { signingKey: privateKey('rsa-root') } }],
    ['its signer identifier names another serial', { tsa: RSA, mutate: { sidSerial: integer(0x0103n) } }],
    ['it has two signers, each valid', { tsa: RSA, mutate: { secondSigner: EC } }],
    ['it has no signer', { tsa: RSA, mutate: { noSigner: true } }],
    // RFC 3161 2.4.2: tsa, if given, names the subject of the signer's certificate.
    ['its tsa field names the subject of the root', { tsa: RSA, tsaName: certificateParts(certificate('rsa-root')).subject }],
    ['its tsa field names the subject of another TSA', { tsa: RSA, tsaName: certificateParts(certificate('ec-tsa')).subject }],
    ['its tsa field is a dNSName', { tsa: RSA, tsaGeneralName: tlv(0x82, Buffer.from('tsa.example')) }],
    ['its tsa field is a URI', { tsa: RSA, tsaGeneralName: tlv(0x86, Buffer.from('https://tsa.example/')) }],
    // ECDSA counts only with the hash of its curve.
    ['it is ECDSA with P-256 and SHA-384', { tsa: EC, alg: 'ES384' }],
    ['it is ECDSA with P-256 and SHA-512', { tsa: EC, alg: 'ES512' }],
    ['it is ECDSA with P-384 and SHA-256', { tsa: EC384, alg: 'ES256' }],
    ['it is ECDSA with P-384 and SHA-512', { tsa: EC384, alg: 'ES512' }],
    ['it is ECDSA with P-521 and SHA-256', { tsa: EC521, alg: 'ES256' }],
    ['it is ECDSA with P-521 and SHA-384', { tsa: EC521, alg: 'ES384' }],
    // RFC 8419 3: Ed25519 with signed attributes takes SHA-512 for the message digest.
    ['it is Ed25519 with SHA-256 as its digestAlgorithm', { tsa: ED25519, mutate: { digestAlgorithm: 'sha256' } }],
    // RFC 5652 5.1: SignedData of an eContentType other than id-data is version 3.
    ['its SignedData is version 1', { tsa: RSA, mutate: { signedDataVersion: 1n } }],
    ['its SignedData is version 4', { tsa: RSA, mutate: { signedDataVersion: 4n } }],
    // RFC 5652 5.3: only unsignedAttrs [1] may follow the signature.
    ['a [2] follows its signature', { tsa: RSA, mutate: { signerInfoTrailer: contextConstructed(2, NULL) } }],
    ['a NULL follows its signature', { tsa: RSA, mutate: { signerInfoTrailer: NULL } }],
    ['a second [1] follows its unsigned attributes', { tsa: RSA, unsignedAttributes: [NOTE], mutate: { signerInfoTrailer: contextConstructed(1, NOTE) } }],
    ['a [2] follows its unsigned attributes', { tsa: RSA, unsignedAttributes: [NOTE], mutate: { signerInfoTrailer: contextConstructed(2, NULL) } }],
    ...UNSUPPORTED.map(([name, options]): [string, TokenOptions] => [`it is signed with ${name}`, options]),
  ];

  it.each(cases)('when %s', async (_name, options) => {
    const { result } = await attestationToken(by(options), ALL);
    expectUnchecked(result, ATTESTATION);
  });

  it('when its imprint is over the text of the signature instead of its octets', async () => {
    const make = (octets: Buffer) =>
      makeToken(octets, { tsa: RSA, mutate: { hashedMessage: createHash('sha256').update(octets.toString('base64url'), 'utf8').digest() } }).toString('base64');
    const { result } = await attestationToken(make, ALL);
    expectUnchecked(result, ATTESTATION);
  });
});

describe('a token that is not DER', () => {
  const ALL = trust('rsa-root', 'ec-root');

  const encodings: [string, (octets: Buffer) => Uint8Array][] = [
    ['an indefinite length', (o) => withIndefiniteLength(makeToken(o, { tsa: RSA }))],
    ['a length in more octets than it needs', (o) => withLongerLength(makeToken(o, { tsa: RSA }))],
    ['a constructed OCTET STRING for eContent', (o) => makeToken(o, { tsa: RSA, mutate: { constructedEContent: true } })],
    ['an INTEGER with a needless leading zero (TSTInfo serialNumber)', (o) => makeToken(o, { tsa: RSA, mutate: { serialNumberContent: Buffer.from([0x00, 0x2a]) } })],
    ['a genTime without Z', (o) => makeToken(o, { tsa: RSA, genTime: '20261027120005' })],
    ['a genTime without seconds', (o) => makeToken(o, { tsa: RSA, genTime: '202610271200Z' })],
    ['a genTime with a comma for the fraction', (o) => makeToken(o, { tsa: RSA, genTime: '20261027120005,5Z' })],
    ['its last octet cut off', (o) => makeToken(o, { tsa: RSA }).subarray(0, -1)],
    ['only its first half', (o) => { const t = makeToken(o, { tsa: RSA }); return t.subarray(0, t.length >> 1); }],
    ['one octet after it', (o) => Buffer.concat([makeToken(o, { tsa: RSA }), Buffer.from([0x00])])],
    ['a second token after it', (o) => Buffer.concat([makeToken(o, { tsa: RSA }), makeToken(o, { tsa: RSA })])],
  ];

  it.each(encodings)('leaves a token with %s unchecked', async (_name, make) => {
    const { result } = await attestationToken(bytes(make), ALL);
    expectUnchecked(result, ATTESTATION);
  });

  // Step 5: "a verifier need not check that the members of a SET OF are in sorted order, or that
  // a genTime fraction has no trailing zero". So such a token may count or be left unchecked;
  // either way it is no problem of the record.
  it.each([
    ['signed attributes out of DER order', (o: Buffer) => makeToken(o, { tsa: RSA, signingTime: '261027120005Z', mutate: { unsortedAttributes: true } })],
    ['certificates out of DER order', (o: Buffer) => makeToken(o, { tsa: EC, mutate: { unsortedCertificates: true } })],
    ['a genTime fraction with a trailing zero', (o: Buffer) => makeToken(o, { tsa: RSA, genTime: '20261027120005.50Z' })],
  ])('may verify a token with %s or leave it unchecked', async (_name, make) => {
    const { result } = await attestationToken(bytes(make), ALL);
    expect(result.problems, formatProblems(result.problems)).toEqual([]);
    expect(result.valid).toBe(true);
    if (!result.timestamps.some((t) => t.at === ATTESTATION)) expectUnchecked(result, ATTESTATION);
  });

  it('verifies the same tokens in DER, so each case above fails for its encoding alone', async () => {
    for (const options of [{ tsa: RSA }, { tsa: RSA, signingTime: '261027120005Z' }, { tsa: EC }, { tsa: RSA, genTime: '20261027120005.5Z' }]) {
      const { result } = await attestationToken(by(options), ALL);
      verifiedAt(result, ATTESTATION);
    }
  });

  // Each passes the schema's base64 pattern.
  it.each([
    ['an empty SEQUENCE', 'MAA='],
    ['three zero octets', 'AAAA'],
    ['one base64 character', 'A'],
    ['base64 of the wrong length', 'AB='],
    ['a certificate', certificate('rsa-tsa').toString('base64')],
    ['a ContentInfo of id-data', sequence(objectIdentifier(OID.data), contextConstructed(0, octetString(Buffer.from('data')))).toString('base64')],
    ['random octets', Buffer.from(Array.from({ length: 300 }, (_, i) => (i * 7919) % 251)).toString('base64')],
  ])('leaves %s unchecked', async (_name, text) => {
    const { result } = await attestationToken(() => text, ALL);
    expectUnchecked(result, ATTESTATION);
  });
});

describe('the signatures a token is on', () => {
  const ALL = trust('rsa-root', 'ec-root', 'mldsa-root');

  it.each([AGREEMENT, STUDIO_AGREEMENT, NARROWING, ATTESTATION])('verifies a token on %s', async (at) => {
    const record = stamped({ [at]: by({ tsa: RSA }) });
    const result = await verify(record, ALL);
    expect(result.timestamps).toEqual([expect.objectContaining({ at, alg: 'RS256' })]);
    expect(result.complete).toBe(true);
  });

  it.each([AGREEMENT, STUDIO_AGREEMENT, NARROWING, ATTESTATION])('leaves a token on %s over other octets unchecked', async (at) => {
    const record = stamped({ [at]: (octets) => by({ tsa: RSA })(Buffer.concat([octets, Buffer.from([0])])) });
    expectUnchecked(await verify(record, ALL), at);
  });

  it("verifies a token on an authority's event signature", async () => {
    const { record: base, at } = exampleWithSignedBinding();
    const record = stamped({ [at]: by({ tsa: EC }) }, base);
    const result = await verify(record, ALL);
    expect(result.timestamps).toEqual([expect.objectContaining({ at, alg: 'ES256' })]);
    expect(result.complete).toBe(true);
  });

  it('lists the tokens of several signatures in record order, each with its own authority', async () => {
    const { record: base, at: binding } = exampleWithSignedBinding();
    const record = stamped(
      {
        [ATTESTATION]: by({ tsa: ML_DSA_65 }),
        [NARROWING]: by({ tsa: ED25519 }),
        [binding]: by({ tsa: EC }),
        [STUDIO_AGREEMENT]: by({ tsa: RSA, alg: 'RS512' }),
        [AGREEMENT]: by({ tsa: RSA }),
      },
      base,
    );
    const result = await verify(record, ALL);
    expect(result.timestamps.map((t) => [t.at, t.alg])).toEqual([
      [AGREEMENT, 'RS256'],
      [STUDIO_AGREEMENT, 'RS512'],
      [binding, 'ES256'],
      [NARROWING, 'Ed25519'],
      [ATTESTATION, 'ML-DSA-65'],
    ]);
    expect(result.complete).toBe(true);
  });

  it('does not count a token on a signature it was not made for', async () => {
    // The token made for the participant's signature of version 1, copied to its narrowing.
    const record = readExample();
    const agreementOctets = signatureOctets(record.agreements[0]!.signatures[0]!);
    const token = by({ tsa: RSA })(agreementOctets);
    const result = await verify(stamped({ [AGREEMENT]: () => token, [NARROWING]: () => token }, record), ALL);
    verifiedAt(result, AGREEMENT);
    expectUnchecked(result, NARROWING);
    expect(result.timestamps).toHaveLength(1);
  });

  it('reports an unchecked token with its signature octets as the external check lists them', async () => {
    const record = stamped({ [NARROWING]: by({ tsa: RSA, mutate: { corruptSignature: true } }) });
    const result = await verify(record, ALL);
    const signature = record.state.events[5]!.actor_signature!;
    expect(result.unchecked).toEqual([
      {
        check: { kind: 'timestamp_token', at: NARROWING, token: signature.timestamp_token, signature: signature.value.split('..')[1] },
        reason: expect.any(String),
      },
    ]);
  });
});

describe('the trusted authorities', () => {
  it('leaves every token unchecked when none is given or the list is empty, and changes nothing else', async () => {
    const record = stamped({ [AGREEMENT]: by({ tsa: RSA }), [ATTESTATION]: by({ tsa: EC }) });
    const none = await verify(record);
    const empty = await verify(record, []);
    for (const result of [none, empty]) {
      expect(result.problems).toEqual([]);
      expect(result.valid).toBe(true);
      expect(result.complete).toBe(false);
      expect(result.timestamps).toEqual([]);
      expect(result.unchecked.map((entry) => [entry.check.kind, entry.check.at])).toEqual([
        ['timestamp_token', AGREEMENT],
        ['timestamp_token', ATTESTATION],
      ]);
      expect(result.signatures).toEqual(checkRecord(record).signatures);
    }
    expect(empty).toEqual(none);
  });

  it('ignores entries that are not certificates, and does not throw on them', async () => {
    const garbage = [
      '',
      'not base64 at all',
      'AAAA',
      'MAA=',
      makeToken(Buffer.from('x'), { tsa: RSA }).toString('base64'),
      certificate('rsa-root').toString('base64').slice(0, 200),
      null,
      42,
      {},
      ['MAA='],
    ] as unknown as string[];
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    const onlyGarbage = await verify(record, garbage);
    expectUnchecked(onlyGarbage, ATTESTATION);
    const withAnchor = await verify(record, [...garbage, ...trust('rsa-root')]);
    verifiedAt(withAnchor, ATTESTATION);
    const anchorFirst = await verify(record, [...trust('rsa-root'), ...garbage]);
    verifiedAt(anchorFirst, ATTESTATION);
  });

  /** Resolvers whose `timestampTrust` throws when it is read, in each way a caller could. */
  const fail = (): never => {
    throw new Error('the trust store cannot be read');
  };
  const failingTrust: [string, () => unknown][] = [
    [
      'a getter that throws',
      () =>
        Object.defineProperty({}, 'timestampTrust', {
          enumerable: true,
          get: fail,
        }),
    ],
    [
      'a getter that throws null',
      () =>
        Object.defineProperty({}, 'timestampTrust', {
          enumerable: true,
          get() {
            throw null;
          },
        }),
    ],
    ['an array whose length throws', () => ({ timestampTrust: new Proxy(trust('rsa-root'), { get: (target, key) => (key === 'length' ? fail() : Reflect.get(target, key)) }) })],
    [
      'an array whose entries throw',
      () => ({ timestampTrust: new Proxy(trust('rsa-root'), { get: (target, key) => (typeof key === 'string' && /^\d+$/.test(key) ? fail() : Reflect.get(target, key)) }) }),
    ],
    [
      'a list-like object whose every property throws',
      () => ({ timestampTrust: { get length(): number { return fail(); }, get 0(): string { return fail(); }, [Symbol.iterator]: fail } }),
    ],
    [
      'a Proxy that throws on every operation',
      () => ({
        timestampTrust: new Proxy([], {
          get: fail,
          has: fail,
          ownKeys: fail,
          getOwnPropertyDescriptor: fail,
          getPrototypeOf: fail,
        }),
      }),
    ],
  ];

  it.each(failingTrust)('resolves with the token unchecked when timestampTrust is %s', async (_name, makeTrust) => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    const resolvers = Object.assign(makeTrust() as object, { keySet, did: didResolver(didKeysOf(record)) }) as Resolvers;
    const result = await verifyRecord(record, resolvers);
    expectConsistent(result, record);
    expectUnchecked(result, ATTESTATION);
    // Everything else is checked as without trusted authorities.
    expect(result.signatures).toEqual(checkRecord(record).signatures);
    expect(result.unchecked.map((entry) => entry.check.kind)).toEqual(['timestamp_token']);
  });

  // An array read by index never calls its iterator: the token may count then, but nothing throws.
  it('resolves when timestampTrust is an array whose iterator throws', async () => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    const timestampTrust = Object.assign(trust('rsa-root'), { [Symbol.iterator]: fail });
    const result = await verifyRecord(record, { keySet, did: didResolver(didKeysOf(record)), timestampTrust });
    expectConsistent(result, record);
    expect(result.problems, formatProblems(result.problems)).toEqual([]);
    if (!result.timestamps.some((t) => t.at === ATTESTATION)) expectUnchecked(result, ATTESTATION);
  });

  // Certificates none of which certifies the RSA TSA, repeated up to the count needed.
  const OTHERS = ['ec-root', 'ec-int', 'mldsa-root', 'unrelated-root', 'short-root', 'ec-mldsa-int', 'ec-tsa', 'mldsa65-tsa'];
  const others = (count: number): string[] => trust(...Array.from({ length: count }, (_, i) => OTHERS[i % OTHERS.length]!));

  it(`reads the first LIMITS.timestampAnchors (${LIMITS.timestampAnchors}) trusted certificates and no more`, async () => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    const last = await verify(record, [...others(LIMITS.timestampAnchors - 1), ...trust('rsa-root')]);
    verifiedAt(last, ATTESTATION);
    const beyond = await verify(record, [...others(LIMITS.timestampAnchors), ...trust('rsa-root')]);
    expectUnchecked(beyond, ATTESTATION);
  });

  it('does not change how key sets and DIDs are resolved', async () => {
    const record = stamped({ [AGREEMENT]: by({ tsa: RSA }), [NARROWING]: by({ tsa: EC }), [ATTESTATION]: by({ tsa: RSA }) });
    const did = didResolver(didKeysOf(record));
    const run = async (resolvers: Resolvers) => {
      const keySetSpy = vi.fn(keySet);
      const didSpy = vi.fn(did);
      const result = await verifyRecord(record, { ...resolvers, keySet: keySetSpy, did: didSpy });
      expectConsistent(result, record);
      return { result, keySets: keySetSpy.mock.calls, dids: didSpy.mock.calls };
    };
    const without = await run({});
    const withTrust = await run({ timestampTrust: ROOTS });
    expect(withTrust.keySets).toEqual(without.keySets);
    expect(withTrust.dids).toEqual(without.dids);
    expect(withTrust.keySets[0]).toEqual([AUTHORITY_KEYS]);
    const notTokens = (result: VerifyResult) => result.unchecked.filter((entry) => entry.check.kind !== 'timestamp_token');
    expect(notTokens(withTrust.result)).toEqual(notTokens(without.result));
    expect(withTrust.result.timestamps).toHaveLength(3);
    expect(withTrust.result.complete).toBe(true);
  });

  it('leaves the key set checks to their resolver: a key set that does not answer leaves them unchecked', async () => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    const result = await verifyRecord(record, { keySet: async () => undefined, did: didResolver(didKeysOf(record)), timestampTrust: ROOTS });
    expectConsistent(result, record);
    expect(result.unchecked.map((entry) => entry.check.kind)).toEqual(['authority_key_set']);
    verifiedAt(result, ATTESTATION);
    expect(result.complete).toBe(false);
  });
});

describe('a record with a problem', () => {
  it('reports the problem and lists no time-stamp, though its token is good', async () => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA }) });
    record.authority.name = 'Another Consent Authority (fictional)';
    const result = await verifyRecord(record, { keySet, did: didResolver(didKeysOf(record)), timestampTrust: ROOTS });
    expectConsistent(result);
    expect(result.problems.map((problem) => problem.rule)).toContain('R20');
    expect(result.valid).toBe(false);
    expect(result.timestamps).toEqual([]);
  });

  it('lists no time-stamp when an external check finds a problem', async () => {
    const record = stamped({ [AGREEMENT]: by({ tsa: RSA }), [ATTESTATION]: by({ tsa: RSA }) });
    const set = keySets[AUTHORITY_KEYS]!;
    const result = await verifyRecord(record, {
      keySet: keySetResolver({ ...keySets, [AUTHORITY_KEYS]: { keys: set.keys.filter((key) => key['kid'] !== record.authority_attestation.kid) } }),
      did: didResolver(didKeysOf(record)),
      timestampTrust: ROOTS,
    });
    expectConsistent(result);
    expect(result.problems).toContainEqual(expect.objectContaining({ rule: 'R20', at: ATTESTATION }));
    expect(result.timestamps).toEqual([]);
  });
});

describe('limits', () => {
  it(`verifies at most LIMITS.timestamps (${LIMITS.timestamps}) tokens, the first in record order, and leaves the rest unchecked`, TIMEOUT, async () => {
    const base = withSignedSuspensions(Math.ceil((LIMITS.timestamps + 2) / 2));
    const pointers = signaturesOf(base).map(({ at }) => at);
    expect(pointers.length).toBeGreaterThan(LIMITS.timestamps + 1);
    const record = stamped(Object.fromEntries(pointers.map((at) => [at, by({ tsa: RSA })])), base);
    const result = await verify(record, ROOTS);
    expect(result.problems, formatProblems(result.problems)).toEqual([]);
    expect(result.timestamps.map((t) => t.at)).toEqual(pointers.slice(0, LIMITS.timestamps));
    const unchecked = result.unchecked.filter((entry) => entry.check.kind === 'timestamp_token').map((entry) => entry.check.at);
    expect(unchecked).toEqual(pointers.slice(LIMITS.timestamps));
    expect(result.complete).toBe(false);
  });

  /** A good RSA token padded by an extension of TSTInfo to exactly `size` octets. */
  function tokenOfSize(octets: Buffer, size: number): Buffer {
    let padding = size - 3_000;
    for (let i = 0; i < 10; i++) {
      const token = makeToken(octets, { tsa: RSA, extensions: [extension('2.999.9.1', false, octetString(Buffer.alloc(padding)))] });
      if (token.length === size) return token;
      padding += size - token.length;
    }
    throw new Error(`no token of ${size} octets`);
  }

  it(`verifies a token of LIMITS.timestampBytes (${LIMITS.timestampBytes}) octets and leaves one of a single octet more unchecked`, TIMEOUT, async () => {
    const atLimit = await attestationToken(bytes((o) => tokenOfSize(o, LIMITS.timestampBytes)), ROOTS);
    verifiedAt(atLimit.result, ATTESTATION);
    const over = await attestationToken(bytes((o) => tokenOfSize(o, LIMITS.timestampBytes + 1)), ROOTS);
    expectUnchecked(over.result, ATTESTATION);
  });

  it('leaves a token of a megabyte unchecked, quickly', TIMEOUT, async () => {
    const huge = Buffer.concat([Buffer.from([0x30, 0x83, 0x10, 0x00, 0x00]), Buffer.alloc(0x100000, 0x05)]);
    const start = performance.now();
    const { result } = await attestationToken(bytes(() => huge), ROOTS);
    expectUnchecked(result, ATTESTATION);
    expect(performance.now() - start).toBeLessThan(20_000);
  });
});

describe('hostile tokens', () => {
  /** `depth` nested SEQUENCEs of definite length around a NULL, built in one pass. */
  function nestedDefinite(depth: number): Buffer {
    const headers: Buffer[] = [];
    let size = 2;
    for (let i = 0; i < depth; i++) {
      const length: number[] = [];
      for (let rest = size; rest > 0; rest = Math.floor(rest / 256)) length.unshift(rest % 256);
      const header = Buffer.from(size < 0x80 ? [0x30, size] : [0x30, 0x80 | length.length, ...length]);
      headers.push(header);
      size += header.length;
    }
    return Buffer.concat([...headers.reverse(), Buffer.from([0x05, 0x00])]);
  }

  const hostile: [string, () => Buffer][] = [
    ['nested definite SEQUENCEs 25,000 deep', () => nestedDefinite(25_000)],
    ['nested indefinite SEQUENCEs 30,000 deep', () => Buffer.concat([Buffer.alloc(60_000, 0).fill(Buffer.from([0x30, 0x80])), Buffer.alloc(60_000, 0)])],
    ['nested [0] EXPLICIT tags 30,000 deep', () => Buffer.concat([Buffer.alloc(60_000, 0).fill(Buffer.from([0xa0, 0x80])), Buffer.alloc(60_000, 0)])],
    ['a length of 2^31 octets over a few', () => Buffer.from([0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x01, 0x00])],
    ['a length in nine octets', () => Buffer.from([0x30, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x00])],
    ['a SET of 40,000 NULLs', () => sequence(objectIdentifier(OID.signedData), contextConstructed(0, sequence(integer(3n), tlv(0x31, Buffer.alloc(80_000).fill(Buffer.from([0x05, 0x00]))))))],
    [
      'SignedData with 10,000 empty certificates',
      () => sequence(objectIdentifier(OID.signedData), contextConstructed(0, sequence(integer(3n), tlv(0x31), sequence(objectIdentifier(OID.tstInfo)), contextConstructed(0, Buffer.alloc(20_000).fill(Buffer.from([0x30, 0x00]))), tlv(0x31)))),
    ],
  ];

  it.each(hostile)('leaves %s unchecked without throwing or hanging', TIMEOUT, async (_name, make) => {
    const token = make();
    expect(token.length).toBeLessThanOrEqual(LIMITS.timestampBytes);
    const start = performance.now();
    const { result } = await attestationToken(bytes(() => token), ROOTS);
    expectUnchecked(result, ATTESTATION);
    expect(performance.now() - start).toBeLessThan(20_000);
  });

  // A single arc of 100,000 octets, a valid DER OID that names a number of some 700,000 bits.
  const LONG_OID = tlv(0x06, Buffer.concat([Buffer.alloc(99_999, 0xff), Buffer.from([0x7f])]));

  // Each is a token signed as it should be, with a value inside that a verifier must not take.
  const nested: [string, () => (octets: Buffer) => string][] = [
    ['a TSA policy OID of 100,000 octets', () => by({ tsa: RSA, policy: LONG_OID })],
    [
      'a TSA certificate with an extension whose OID is of 100,000 octets',
      () => {
        const value = octetString(Buffer.from('unknown'));
        const extensions = [...tsaExtensions(spkiOf(RSA.key), RSA_ROOT), sequence(LONG_OID, value)];
        return by({ tsa: madeTsa('TSA with a Long Extension OID', RSA.key, { issuer: RSA_ROOT, extensions }) });
      },
    ],
  ];

  it.each(nested)('leaves a token with %s unchecked, quickly', TIMEOUT, async (_name, maker) => {
    const make = maker();
    const record = stamped({ [ATTESTATION]: make });
    expect(Buffer.from(record.authority_attestation.timestamp_token!, 'base64').length).toBeLessThanOrEqual(LIMITS.timestampBytes);
    const start = performance.now();
    const result = await verify(record, ROOTS);
    expect(performance.now() - start).toBeLessThan(5_000);
    expectUnchecked(result, ATTESTATION);
  });

  // RFC 3161 bounds neither INTEGER, and step 5 does not either: a verifier may take them or not,
  // but must not take long.
  it.each([
    ['a TSTInfo serialNumber of 100,000 octets', { tsa: RSA, mutate: { serialNumberContent: Buffer.alloc(100_000, 0x7f) } }],
    ['a TSTInfo nonce of 100,000 octets', { tsa: RSA, nonce: (1n << 799_990n) + 1n }],
  ] as [string, TokenOptions][])('verifies a token with %s or leaves it unchecked, quickly', TIMEOUT, async (_name, options) => {
    const record = stamped({ [ATTESTATION]: by(options) });
    expect(Buffer.from(record.authority_attestation.timestamp_token!, 'base64').length).toBeLessThanOrEqual(LIMITS.timestampBytes);
    const start = performance.now();
    const result = await verify(record, ROOTS);
    expect(performance.now() - start).toBeLessThan(5_000);
    expect(result.valid).toBe(true);
    if (!result.timestamps.some((t) => t.at === ATTESTATION)) expectUnchecked(result, ATTESTATION);
  });

  // Three times fits in the certificates a verifier reads of a token; 60 times need not.
  it.each([3, 60])('leaves unchecked a token whose certificates repeat a root and its impostor %i times', TIMEOUT, async (times) => {
    const certificates = [RSA.cert, ...Array.from({ length: times }, () => [certificate('rsa-root'), certificate('impostor-root')]).flat()];
    const start = performance.now();
    const { result } = await attestationToken(by({ tsa: RSA, certificates }), trust('unrelated-root'));
    expectUnchecked(result, ATTESTATION);
    expect(performance.now() - start).toBeLessThan(20_000);
  });

  it('never throws on a token with one octet changed, and never reports another time or signature', TIMEOUT, async () => {
    const record = stamped({ [ATTESTATION]: by({ tsa: RSA, genTime: '20261027120005.25Z' }) });
    const original = record.authority_attestation.timestamp_token!;
    const good = await verify(record, ROOTS);
    const expected = verifiedAt(good, ATTESTATION);
    const token = Buffer.from(original, 'base64');
    const next = random(3161);
    let verified = 0;
    for (let i = 0; i < 200; i++) {
      const mutated = Buffer.from(token);
      const at = Math.floor(next() * mutated.length);
      mutated[at] = mutated[at]! ^ (1 + Math.floor(next() * 255));
      record.authority_attestation.timestamp_token = mutated.toString('base64');
      const result = await verifyRecord(record, { keySet, did: didResolver(didKeysOf(record)), timestampTrust: ROOTS });
      expectConsistent(result, record);
      expect(result.valid, `octet ${at}`).toBe(true);
      for (const entry of result.timestamps) {
        expect(entry.at, `octet ${at}`).toBe(ATTESTATION);
        expect(entry.time, `octet ${at}`).toBe(expected.time);
        verified += 1;
      }
    }
    // Most changes break the token; a few may hit octets nothing covers or checks.
    expect(verified).toBeLessThan(200);
  });

  it('gives the same result when called twice', async () => {
    const record = stamped({ [AGREEMENT]: by({ tsa: RSA }), [NARROWING]: by({ tsa: EC, mutate: { corruptSignature: true } }), [ATTESTATION]: by({ tsa: ML_DSA_65 }) });
    const first = await verify(record, ROOTS);
    const second = await verify(record, ROOTS);
    expect(second).toEqual(first);
    expect(first.timestamps.map((t) => t.at)).toEqual([AGREEMENT, ATTESTATION]);
  });
});

describe('the work a record can make the chain do', () => {
  /** The reason of an unchecked token about its chain budget (the call's or the token's). */
  const BUDGET = /too many candidate certificates/i;
  /** P-256 keys for the CAs below: the last signs, the others do not. */
  const KEYS = Array.from({ length: 7 }, () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey);
  const SIGNER = KEYS[KEYS.length - 1]!;

  /**
   * A token whose TSA certificate names an issuer that `impostors` CAs in the token share, each
   * with another key than the one that signed the certificate and each certified by the RSA root:
   * a verifier tries each of them before it gives up. With `genuine`, the CA that did sign it is
   * among them. The TSA certificate has no authority key identifier to tell them apart. Every
   * certificate is new, so that no check of one token is one of another.
   */
  function impostorToken(i: number, impostors: number, genuine = false): TokenOptions {
    const caName = testName(`Budget CA ${i}`);
    const ca = (key: KeyObject, j: number) =>
      makeCertificate({
        subject: caName,
        publicKey: key,
        issuer: RSA_ROOT,
        serial: BigInt(i * 1000 + j + 1),
        extensions: [basicConstraints(true), keyUsage(keyUsageBits(KEY_USAGE.keyCertSign, KEY_USAGE.cRLSign))],
      });
    const cas = Array.from({ length: impostors }, (_, j) => ca(KEYS[j % (KEYS.length - 1)]!, j));
    if (genuine) cas.push(ca(SIGNER, impostors));
    const cert = makeCertificate({
      subject: testName(`Budget TSA ${i}`),
      publicKey: RSA.key,
      issuer: { name: caName, key: SIGNER, spki: spkiOf(SIGNER) },
      serial: BigInt(i * 1000),
      extensions: [basicConstraints(false), keyUsage(keyUsageBits(KEY_USAGE.digitalSignature)), extendedKeyUsage(true, OID.timeStamping)],
    });
    return { tsa: { name: `Budget TSA ${i}`, cert, key: RSA.key, chain: cas } };
  }

  /** The first LIMITS.timestamps signatures of a record with enough signed suspensions. */
  function manySignatures(): { base: ConsentRecord; pointers: string[] } {
    const base = withSignedSuspensions(Math.ceil(LIMITS.timestamps / 2));
    const pointers = signaturesOf(base)
      .map(({ at }) => at)
      .slice(0, LIMITS.timestamps);
    expect(pointers).toHaveLength(LIMITS.timestamps);
    return { base, pointers };
  }

  function reasonAt(result: VerifyResult, at: string): string {
    return result.unchecked.find((entry) => entry.check.kind === 'timestamp_token' && entry.check.at === at)?.reason ?? '(verified)';
  }

  it('finds the CA that signed the TSA certificate among impostors with its name', async () => {
    const { result } = await attestationToken(by(impostorToken(1, 6, true)), trust('rsa-root'));
    expect(verifiedAt(result, ATTESTATION).chain).toEqual(['ES256', 'RS256']);
  });

  it('leaves a token with only impostors unchecked for its chain, not for a budget', async () => {
    const { result } = await attestationToken(by(impostorToken(1, 6)), trust('rsa-root'));
    expectUnchecked(result, ATTESTATION);
    expect(reasonAt(result, ATTESTATION)).not.toMatch(BUDGET);
  });

  // A token carries few certificates, but the consumer may trust many with one name: here 40,
  // each with a key of its own and none the key that signed the TSA certificate.
  it('gives up on a token after 32 signature checks, and goes on with the next token', TIMEOUT, async () => {
    const options = impostorToken(1, 0);
    const caName = certificateParts(options.tsa.cert).issuer;
    const anchors = Array.from({ length: 40 }, (_, j) =>
      makeCertificate({
        subject: caName,
        publicKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey,
        issuer: RSA_ROOT,
        serial: BigInt(900_000 + j),
        extensions: [basicConstraints(true), keyUsage(keyUsageBits(KEY_USAGE.keyCertSign, KEY_USAGE.cRLSign))],
      }).toString('base64'),
    );
    const record = stamped({ [AGREEMENT]: by(options), [ATTESTATION]: by({ tsa: RSA }) });
    const start = performance.now();
    const result = await verify(record, [...anchors, ...trust('rsa-root')]);
    expect(performance.now() - start).toBeLessThan(2_000);
    expectUnchecked(result, AGREEMENT);
    expect(reasonAt(result, AGREEMENT)).toMatch(BUDGET);
    verifiedAt(result, ATTESTATION);
  });

  it(`leaves ${LIMITS.timestamps} tokens of RSA TSAs with a 3,005-bit public exponent unchecked, quickly`, TIMEOUT, async () => {
    const { base, pointers } = manySignatures();
    const key = privateKey('huge-exponent-tsa');
    // A certificate of its own for each token.
    const tokens = pointers.map((at, i) => [at, by({ tsa: madeTsa(`Huge Exponent TSA ${i}`, key, { issuer: RSA_ROOT }) })]);
    const record = stamped(Object.fromEntries(tokens), base);
    const start = performance.now();
    const result = await verify(record, ROOTS);
    const elapsed = performance.now() - start;
    expect(result.timestamps).toEqual([]);
    for (const at of pointers) expectUnchecked(result, at);
    expect(elapsed).toBeLessThan(2_000);
  });

  it('stops building chains after 256 signature checks in a call, and leaves the tokens after unchecked, quickly', TIMEOUT, async () => {
    const { base, pointers } = manySignatures();
    const [first, ...rest] = pointers;
    // The first token is good; each of the others makes a verifier check at least 6 signatures.
    const tokens = rest.map((at, i) => [at, by(impostorToken(i + 1, 6))]);
    const record = stamped({ [first!]: by({ tsa: RSA }), ...Object.fromEntries(tokens) }, base);
    const start = performance.now();
    const result = await verify(record, ROOTS);
    const elapsed = performance.now() - start;
    expect(result.timestamps.map((t) => t.at)).toEqual([first]);
    for (const at of rest) expectUnchecked(result, at);
    expect(reasonAt(result, rest[0]!)).not.toMatch(BUDGET);
    // The first token takes at least one check and each other at least 6, so the budget runs out
    // by the 43rd of them at the latest, and every one after it is unchecked for that.
    for (const at of rest.slice(Math.ceil(256 / 6))) expect(reasonAt(result, at), at).toMatch(BUDGET);
    expect(elapsed).toBeLessThan(2_000);
  });
});

describe('tokens made by OpenSSL (fixtures/tsa/interop-*, make-interop.sh)', () => {
  const record = (): ConsentRecord => JSON.parse(fixtureText('interop-record.json')) as ConsentRecord;
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  /** What `openssl ts -reply -text` reports of a token: policy, genTime, and the TSTInfo's TSA name. */
  function report(file: string): { policy: string; time: string; tsa: string | undefined } {
    const text = fixtureText(file).replace(/\r/g, '');
    const field = (name: string): string => {
      const match = new RegExp(`^${name}: (.*)$`, 'm').exec(text);
      if (match === null) throw new Error(`${file} has no ${name}`);
      return match[1]!.trim();
    };
    const time = /^(\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.(\d+))? (\d{4}) GMT$/.exec(field('Time stamp'));
    if (time === null) throw new Error(`${file}: unexpected time ${field('Time stamp')}`);
    const [, month, day, hours, minutes, seconds, fraction, year] = time;
    const two = (n: number) => String(n).padStart(2, '0');
    const iso = `${year}-${two(MONTHS.indexOf(month!) + 1)}-${two(Number(day))}T${hours}:${minutes}:${seconds}.${(fraction ?? '').padEnd(3, '0').slice(0, 3)}Z`;
    const name = field('TSA');
    // `DirName:/O=a/CN=b` lists the RDNs in the order of the Name.
    return { policy: field('Policy OID'), time: iso, tsa: name === 'unspecified' ? undefined : name.replace(/^DirName:\//, '').split('/').join(', ') };
  }

  const TOKENS = [
    { at: AGREEMENT, file: 'interop-rsa', alg: 'RS256', chain: ['RS256'], quantumResistant: false, tsa: 'rsa-tsa', root: 'rsa-root' },
    { at: NARROWING, file: 'interop-ecdsa', alg: 'ES256', chain: ['ES256', 'ES256'], quantumResistant: false, tsa: 'ec-tsa', root: 'ec-root' },
    { at: ATTESTATION, file: 'interop-mldsa65', alg: 'ML-DSA-65', chain: ['ML-DSA-65'], quantumResistant: true, tsa: 'mldsa65-tsa', root: 'mldsa-root' },
  ];

  it('is a valid record that carries the committed tokens', () => {
    const fixture = record();
    const checked = checkRecord(fixture);
    expect(checked.problems, formatProblems(checked.problems)).toEqual([]);
    const carried = Object.fromEntries(signaturesOf(fixture).map(({ at, signature }) => [at, signature.timestamp_token]));
    for (const { at, file } of TOKENS) expect(carried[at], at).toBe(fixtureText(`${file}.b64`).trim());
    expect(tokenPointers(fixture)).toEqual(TOKENS.map(({ at }) => at));
  });

  it("reports each token's time, policy and authority as OpenSSL does", async () => {
    const result = await verify(record(), ROOTS);
    expect(result.problems, formatProblems(result.problems)).toEqual([]);
    expect(result.timestamps).toEqual(
      TOKENS.map(({ at, file, alg, chain, quantumResistant, tsa: name }) => {
        const { policy, time, tsa: reported } = report(`${file}.txt`);
        // The ML-DSA token's TSTInfo names no TSA: its certificate's subject is the reference.
        if (reported !== undefined) expect(reported).toBe(subjectOf(name));
        return { at, time, alg, chain, quantumResistant, tsa: subjectOf(name), policy };
      }),
    );
    expect(result.complete).toBe(true);
  });

  it.each(TOKENS)('verifies the token on $at against its own root only', async ({ at, root }) => {
    const result = await verify(record(), trust(root));
    expect(result.timestamps.map((t) => t.at)).toEqual([at]);
    for (const other of TOKENS) if (other.at !== at) expectUnchecked(result, other.at);
  });

  it("does not count OpenSSL's token of P-256 with SHA-384, which OpenSSL verifies (interop-ecdsa-sha384)", async () => {
    expect(report('interop-ecdsa-sha384.txt').policy).toBe('2.999.1.4');
    const token = fixtureText('interop-ecdsa-sha384.b64').trim();
    const result = await verify(stamped({ [STUDIO_AGREEMENT]: () => token }, record()), ROOTS);
    expectUnchecked(result, STUDIO_AGREEMENT);
    // The same TSA's token with SHA-256 counts.
    expect(verifiedAt(result, NARROWING).alg).toBe('ES256');
  });

  it('does not count the RSA token on another signature', async () => {
    const token = fixtureText('interop-rsa.b64').trim();
    const moved = stamped({ [NARROWING]: () => token }, record());
    const result = await verify(moved, ROOTS);
    verifiedAt(result, AGREEMENT);
    expectUnchecked(result, NARROWING);
  });
});
