import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { LIMITS, verifyHistory, verifyRecord } from '../src/index';
import type { HistoryEvidence, HistoryResolvers, HistoryResult, Jwk, LogEntry, VerifiedHistoryProof } from '../src/index';
import {
  REPO_ROOT_URL,
  VECTORS_URL,
  base64url,
  decodeUtf8,
  didKeysOf,
  didResolver,
  digest,
  isJsonPointer,
  jcs,
  keySetResolver,
  readExample,
  readExampleText,
  readKeySets,
  timeBound,
  type ConsentRecord,
} from './helpers';
import {
  ALGORITHMS,
  AUTHORITY,
  ENTRY_FORMS,
  HISTORY_PROFILE,
  HISTORY_RULE_IDS,
  HISTORY_URL,
  SUCCESSOR,
  authorityKey,
  bitOf,
  buildTree,
  commitmentTo,
  describeResult,
  edited,
  foldPath,
  headSeq,
  headerOf,
  inForm,
  indexOf,
  keySetsWithKey,
  leafHash,
  leafOf,
  listing,
  logResolver,
  logged,
  madeOf,
  makeCheckpoint,
  neighbours,
  newCheckpoint,
  newKey,
  nodeHash,
  otherPadBits,
  plus,
  readHistoryIndex,
  readLogFile,
  readTrees,
  readVectorBytes,
  readVectorRecord,
  resolversFor,
  rulesOf,
  signCheckpoint,
  withAuthorityId,
  withCorrection,
  withoutWithdrawal,
  type HistoryCase,
  type HistoryProof,
  type Leaf,
  type Made,
  type SignedCheckpoint,
  type SigningKey,
} from './history-helpers';

// spec/history.md. The example record has seven events; the last, the participant's withdrawal,
// was recorded at 2026-10-22T16:45:00Z, and its as_of is 2026-10-27T12:00:00Z.

const AUTHORITY_KEYS = `${AUTHORITY}/.well-known/jwks.json`;
const SUCCESSOR_KEYS = `${SUCCESSOR}/.well-known/jwks.json`;
const STRANGER = 'https://stranger.example';
const WITHDRAWN_AT = '2026-10-22T16:45:00Z';
const DAY = 24 * 60 * 60 * 1000;
const LOG_TIMEOUT = { timeout: 120_000 };

const example = readExample();

/** The authority's checkpoints 1 to 4 over the example record: their heads are events 1, 5, 6 and 7. */
const AS_OF = ['2026-09-20T00:00:00Z', '2026-10-13T00:00:00Z', '2026-10-20T00:00:00Z', '2026-10-24T00:00:00Z'] as const;
const checkpoints = AS_OF.map((asOf, i) => makeCheckpoint(example, i + 1, asOf)) as [Made, Made, Made, Made];
const log = checkpoints.map((made) => made.entry);
const latest = checkpoints[3];

const verifyExample = (evidence: HistoryEvidence, entries: readonly LogEntry[] | undefined = log) =>
  verifyHistory(example, evidence, resolversFor(example, entries));

/**
 * What src/types.ts documents about any result: `valid` and `complete`, well-formed problems and
 * reasons, and that every piece of evidence given is accounted for exactly once.
 */
function expectConsistent(result: HistoryResult, evidence: { commitment?: unknown; proofs?: readonly unknown[] }): void {
  const about = describeResult(result);
  expect(result.valid, about).toBe(result.record.valid && result.problems.length === 0);
  expect(result.complete, about).toBe(result.valid && result.record.complete && result.unchecked.length === 0);
  for (const problem of result.problems) {
    expect(HISTORY_RULE_IDS).toContain(problem.rule);
    expect(isJsonPointer(problem.at), problem.at).toBe(true);
    expect(problem.message.length).toBeGreaterThan(0);
  }
  for (const entry of result.unchecked) {
    expect(isJsonPointer(entry.at), entry.at).toBe(true);
    expect(entry.reason.length).toBeGreaterThan(0);
  }
  const under = (at: string, place: string) => at === place || at.startsWith(`${place}/`);
  const outcomes = (place: string, verified: boolean) => [
    ...(verified ? ['verified'] : []),
    ...(result.problems.some((p) => under(p.at, place)) ? ['problem'] : []),
    ...(result.unchecked.some((u) => under(u.at, place)) ? ['unchecked'] : []),
  ];
  (evidence.proofs ?? []).forEach((_, i) => {
    const place = `/proofs/${i}`;
    const found = outcomes(place, result.proofs.some((proof) => proof.at === place));
    expect(found.length, `${place} is ${found.join(' and ') || 'not accounted for'}\n${about}`).toBeGreaterThan(0);
    // A proof with a problem may also have a check that could not run; a verified one has neither.
    if (found[0] === 'verified') expect(found, about).toEqual(['verified']);
  });
  if (evidence.commitment === undefined) expect(result.commitment).toBeUndefined();
  else expect(outcomes('/commitment', result.commitment !== undefined), about).toHaveLength(1);
}

function expectVerified(result: HistoryResult, evidence: { commitment?: unknown; proofs?: readonly unknown[] }): void {
  expectConsistent(result, evidence);
  const about = describeResult(result);
  expect(result.valid, about).toBe(true);
  expect(result.unchecked, about).toEqual([]);
  expect(result.complete, about).toBe(true);
  expect(result.proofs.map((proof) => proof.at)).toEqual((evidence.proofs ?? []).map((_, i) => `/proofs/${i}`));
  expect(result.commitment !== undefined).toBe(evidence.commitment !== undefined);
}

/** The evidence is neither confirmed nor called false. */
function expectUnchecked(result: HistoryResult, evidence: { commitment?: unknown; proofs?: readonly unknown[] }): void {
  expectConsistent(result, evidence);
  const about = describeResult(result);
  expect(result.problems, about).toEqual([]);
  expect(result.valid, about).toBe(true);
  expect(result.unchecked.length, about).toBeGreaterThan(0);
  expect(result.complete, about).toBe(false);
}

/** Every problem is under `rule`, so that the case tests that rule on its own. */
function expectOnly(result: HistoryResult, rule: string, evidence: { commitment?: unknown; proofs?: readonly unknown[] }): void {
  expectConsistent(result, evidence);
  expect(rulesOf(result), describeResult(result)).toEqual([rule]);
  expect(result.valid).toBe(false);
}

/** The single proof of a result that must have been verified. */
function verifiedProof(result: HistoryResult): VerifiedHistoryProof {
  expect(result.proofs, describeResult(result)).toHaveLength(1);
  return result.proofs[0]!;
}

// ---------------------------------------------------------------------------------------
// Test vectors

const index = readHistoryIndex();

/** Proofs whose fault, or whose form, only the text shows. */
const TEXT_ONLY = new Set(['duplicate-member-name', 'not-utf-8'].map((name) => `history/proofs/${name}.json`));

describe('history test vector index', () => {
  it('counts its cases, gives each an id of its own and names the extension', () => {
    expect(index.profile).toBe(HISTORY_PROFILE);
    expect(index.count).toBe(index.cases.length);
    expect(new Set(index.cases.map((vector) => vector.id)).size).toBe(index.cases.length);
  });

  it('expects every rule, "valid" and "unchecked" somewhere, and nothing else', () => {
    const rules = HISTORY_RULE_IDS.filter((rule) => rule !== 'limit' && rule !== 'internal');
    expect([...new Set(index.cases.map((vector) => vector.expect))].sort()).toEqual([...rules, 'unchecked', 'valid'].sort());
  });

  it('names files that exist, and uses every file', () => {
    const used = new Set(index.cases.flatMap((vector) => [vector.record, ...(vector.proofs ?? []), ...(vector.log === undefined ? [] : [vector.log])]));
    for (const file of used) expect(existsSync(new URL(file, VECTORS_URL)), file).toBe(true);
    const present = ['records', 'proofs', 'logs'].flatMap((folder) => readdirSync(new URL(`${folder}/`, HISTORY_URL)).map((name) => `history/${folder}/${name}`));
    expect([...used].filter((file) => file.startsWith('history/')).sort()).toEqual(present.sort());
  });
});

describe('verifyHistory on every history test vector', () => {
  /** The entries of a vector's log, the text of each as a string or as bytes. */
  function entriesOf(vector: HistoryCase, form: 'string' | 'bytes'): LogEntry[] | undefined {
    if (vector.log === undefined) return undefined;
    const entries = readLogFile(vector.log).map(({ entry, logged_at: loggedAt }) => ({ entry, loggedAt }) as LogEntry);
    return form === 'string' ? entries : inForm(entries, (text) => new TextEncoder().encode(text));
  }

  function expectOutcome(vector: HistoryCase, result: HistoryResult): void {
    const given = { commitment: vector.commitment, proofs: vector.proofs ?? [] };
    expect(result.record.valid, describeResult(result)).toBe(true);
    expect(result.record.complete).toBe(true);
    if (vector.expect === 'valid') expectVerified(result, given);
    else if (vector.expect === 'unchecked') expectUnchecked(result, given);
    else {
      expectConsistent(result, given);
      expect(rulesOf(result), describeResult(result)).toContain(vector.expect);
      expect(result.valid).toBe(false);
    }
  }

  it.each([...index.cases])('$id ($expect): $description', async (vector: HistoryCase) => {
    const recordBytes = readVectorBytes(vector.record);
    const record = JSON.parse(decodeUtf8(recordBytes)) as ConsentRecord;
    const files = vector.proofs ?? [];
    const proofBytes = files.map(readVectorBytes);

    const asText = await verifyHistory(
      recordBytes,
      { proofs: proofBytes, ...(vector.commitment === undefined ? {} : { commitment: new TextEncoder().encode(JSON.stringify(vector.commitment)) }) },
      resolversFor(record, entriesOf(vector, 'bytes')),
    );
    expectOutcome(vector, asText);
    if (files.some((file) => TEXT_ONLY.has(file))) return;

    const proofs = proofBytes.map((bytes) => JSON.parse(decodeUtf8(bytes)) as HistoryProof);
    const asValues = await verifyHistory(
      record,
      { proofs, ...(vector.commitment === undefined ? {} : { commitment: vector.commitment }) },
      resolversFor(record, entriesOf(vector, 'string')),
    );
    expectOutcome(vector, asValues);
    expect(asValues.proofs).toEqual(asText.proofs);
    expect(asValues.commitment).toEqual(asText.commitment);
    expect(rulesOf(asValues)).toEqual(rulesOf(asText));

    for (const verified of asValues.proofs) {
      const proof = proofs[Number(verified.at.split('/')[2])]!;
      const { checkpoint } = proof.signed_checkpoint;
      expect(verified).toMatchObject({ authorityId: checkpoint.authority_id, number: checkpoint.number, asOf: checkpoint.as_of, seq: proof.leaf.seq });
      expect(verified.laterEvents).toBe(record.state.events.length - proof.leaf.seq);
    }
  });
});

describe('tree.json', () => {
  it.each(readTrees())('$id: the same root and paths from the leaves and the empty places', (tree) => {
    const used = new Set<string>();
    const built = buildTree(
      tree.leaves.map((entry) => entry.leaf),
      (place) => {
        expect(Object.hasOwn(tree.empty_places, place), `empty place ${place}`).toBe(true);
        used.add(place);
        return Buffer.from(tree.empty_places[place]!, 'base64url');
      },
    );
    expect(base64url(built.root)).toBe(tree.root);
    expect([...used].sort()).toEqual(Object.keys(tree.empty_places).sort());
    for (const entry of tree.leaves) {
      const { record_uri: uri } = entry.leaf;
      expect(indexOf(uri).toString('hex')).toBe(entry.index);
      expect(base64url(leafHash(entry.leaf))).toBe(entry.leaf_hash);
      expect(built.paths.get(uri)).toEqual(entry.path);
      expect(base64url(foldPath(uri, leafHash(entry.leaf), entry.path))).toBe(tree.root);
    }
  });

  it('holds a tree with empty places and a long shared prefix, and one with a single leaf', () => {
    const [eight, one] = readTrees();
    expect(eight!.leaves).toHaveLength(8);
    expect(Math.max(...eight!.leaves.map((entry) => entry.path.length))).toBeGreaterThan(16);
    expect(Object.keys(eight!.empty_places).length).toBeGreaterThan(8);
    expect(one!.leaves).toHaveLength(1);
    expect(one!.leaves[0]!.path).toEqual([]);
    expect(one!.root).toBe(one!.leaves[0]!.leaf_hash);
  });
});

// ---------------------------------------------------------------------------------------
// The API

describe('what a result says', () => {
  it('says nothing about evidence when none is given', async () => {
    for (const evidence of [{}, { proofs: [] }]) {
      const result = await verifyExample(evidence);
      expect(result).toEqual({ record: await verifyRecord(example, resolversFor(example)), valid: true, complete: true, problems: [], unchecked: [], proofs: [] });
    }
  });

  it('gives the instants around a commitment, and no next one for the last event', async () => {
    const events = example.state.events;
    const middle = await verifyExample({ commitment: commitmentTo(example, 5) });
    expect(middle.commitment).toEqual({ seq: 5, recordedAt: events[4]!.recorded_at, nextRecordedAt: events[5]!.recorded_at });
    const last = await verifyExample({ commitment: commitmentTo(example, 7) });
    expect(last.commitment).toEqual({ seq: 7, recordedAt: WITHDRAWN_AT });
    expect(Object.hasOwn(last.commitment!, 'nextRecordedAt')).toBe(false);
  });

  it('checks a commitment without any resolver, and does not call the record complete', async () => {
    const result = await verifyHistory(example, { commitment: commitmentTo(example, 5) });
    expect(result.commitment?.seq).toBe(5);
    expect(result.valid).toBe(true);
    expect(result.unchecked).toEqual([]);
    expect(result.record.complete).toBe(false);
    expect(result.complete).toBe(false);
  });

  it('gives for each proof its checkpoint, the one before it, the log time and what came later', async () => {
    const proofs = [checkpoints[0].proof, checkpoints[1].proof, latest.proof];
    const result = await verifyExample({ proofs });
    expectVerified(result, { proofs });
    const common = { authorityId: AUTHORITY, alg: 'Ed25519', quantumResistant: false, conflictingEntries: 0, unrecognizedEntries: 0 };
    expect(result.proofs).toEqual([
      { ...common, at: '/proofs/0', number: 1, asOf: AS_OF[0], loggedAt: log[0]!.loggedAt, seq: 1, laterEvents: 6 },
      { ...common, at: '/proofs/1', number: 2, asOf: AS_OF[1], previousAsOf: AS_OF[0], loggedAt: log[1]!.loggedAt, seq: 5, laterEvents: 2 },
      { ...common, at: '/proofs/2', number: 4, asOf: AS_OF[3], previousAsOf: AS_OF[2], loggedAt: log[3]!.loggedAt, seq: 7, laterEvents: 0 },
    ]);
    expect(Object.hasOwn(result.proofs[0]!, 'previousAsOf')).toBe(false);
  });

  it('keeps the order in which the proofs were given, and judges each on its own', async () => {
    const broken = edited(checkpoints[1].proof, (proof) => proof.path.reverse());
    const proofs = [latest.proof, broken, checkpoints[0].proof];
    const result = await verifyExample({ proofs });
    expectOnly(result, 'H4', { proofs });
    expect(result.proofs.map((proof) => [proof.at, proof.number])).toEqual([
      ['/proofs/0', 4],
      ['/proofs/2', 1],
    ]);
  });

  it('names the algorithm of the signature on the log entry, not of the one in the proof', async () => {
    const key = newKey('ML-DSA-65');
    const signed = signCheckpoint(latest.signed.checkpoint, { key });
    const sets = keySetsWithKey(key.jwk);
    const result = await verifyHistory(example, { proofs: [latest.proof] }, resolversFor(example, [...log.slice(0, 3), logged(signed)], sets));
    expect(verifiedProof(result)).toMatchObject({ alg: 'ML-DSA-65', quantumResistant: true });
    const reverse = await verifyHistory(example, { proofs: [{ ...latest.proof, signed_checkpoint: signed }] }, resolversFor(example, log, sets));
    expect(verifiedProof(reverse)).toMatchObject({ alg: 'Ed25519', quantumResistant: false });
  });

  it('counts the entries that do not count in two groups, and takes neither for the one before', async () => {
    const root = randomBytes(32);
    const conflicting = [
      // The number of checkpoint 3, at a later instant.
      logged(signCheckpoint(newCheckpoint(3, '2026-10-21T00:00:00Z', root))),
      // An instant before checkpoint 3.
      logged(signCheckpoint(newCheckpoint(9, '2026-10-19T00:00:00Z', root)), '2026-10-21T01:00:00Z'),
    ];
    const unrecognized = [
      logged(signCheckpoint(newCheckpoint(4, '2026-10-22T00:00:00Z', root), { key: authorityKey(STRANGER) })),
      { entry: 'not a checkpoint', loggedAt: '2026-10-22T02:00:00Z' },
      logged(signCheckpoint(newCheckpoint(5, '2026-10-22T03:00:00Z', root), { signer: STRANGER })),
      // The log lists it for this authority, so it is gone through, but it names another one.
      logged(signCheckpoint(newCheckpoint(6, '2026-10-22T04:00:00Z', root, SUCCESSOR))),
    ];
    // A repetition of an entry that counts belongs to neither group.
    const repeated = { ...log[2]!, loggedAt: '2026-10-22T06:00:00Z' };
    const entries = [...log.slice(0, 3), ...conflicting, ...unrecognized, repeated, log[3]!];
    const result = await verifyHistory(example, { proofs: [latest.proof] }, { ...resolversFor(example), checkpoints: listing(entries) });
    expect(verifiedProof(result)).toMatchObject({ number: 4, previousAsOf: AS_OF[2], conflictingEntries: 2, unrecognizedEntries: 4 });
  });

  it('counts entries after the checkpoint too, since they say something about the keys', async () => {
    const later = logged(signCheckpoint(newCheckpoint(4, '2026-10-26T00:00:00Z')));
    const result = await verifyExample({ proofs: [checkpoints[0].proof] }, [...log, later]);
    expect(verifiedProof(result)).toMatchObject({ number: 1, conflictingEntries: 1, unrecognizedEntries: 0 });
  });

  it('gives the first time at which the log added the checkpoint', async () => {
    const again = logged(signCheckpoint(latest.signed.checkpoint, { signedAt: '2026-10-25T00:00:00Z' }), '2026-10-25T00:01:00Z');
    const result = await verifyExample({ proofs: [latest.proof] }, [...log, log[3]!, again]);
    expect(verifiedProof(result)).toMatchObject({ loggedAt: log[3]!.loggedAt, conflictingEntries: 0 });
  });

  it('gives the time of the entry that counts when an earlier one with the same checkpoint does not', async () => {
    const early = logged(latest.signed, '2026-10-23T00:00:00Z');
    const result = await verifyExample({ proofs: [latest.proof] }, [...log.slice(0, 3), early, log[3]!]);
    expect(verifiedProof(result)).toMatchObject({ loggedAt: log[3]!.loggedAt, conflictingEntries: 1 });
  });

  it('gives the same result for a record and evidence as values, strings and bytes', async () => {
    const commitment = commitmentTo(example, 5);
    const bytes = (text: string) => new TextEncoder().encode(text);
    const forms: [unknown, HistoryEvidence][] = [
      [example, { commitment, proofs: [latest.proof] }],
      [readExampleText(), { commitment: JSON.stringify(commitment), proofs: [JSON.stringify(latest.proof)] }],
      [bytes(readExampleText()), { commitment: bytes(JSON.stringify(commitment)), proofs: [bytes(JSON.stringify(latest.proof))] }],
    ];
    const results = await Promise.all(
      forms.flatMap(([record, evidence]) =>
        ENTRY_FORMS.map(([, form]) => verifyHistory(record, evidence, resolversFor(example, inForm(log, form)))),
      ),
    );
    expectVerified(results[0]!, forms[0]![1]);
    for (const result of results.slice(1)) expect(result).toEqual(results[0]);
  });

  it('leaves its input as it was', async () => {
    const evidence = { commitment: commitmentTo(example, 5), proofs: [latest.proof] };
    const before = structuredClone({ example, evidence, log });
    await verifyExample(evidence);
    expect({ example, evidence, log }).toEqual(before);
  });
});

describe('evidence against a record that is not valid', () => {
  const evidence = { commitment: commitmentTo(example, 5), proofs: [latest.proof, { not: 'a proof' }] };

  it.each<[string, unknown]>([
    ['one that breaks a rule', edited(example, (record) => (record.state.events[2]!.recorded_at = '2026-10-03T07:45:01Z'))],
    ['one that breaks the schema', { ...example, authority: undefined }],
    ['text that is not JSON', 'no record'],
    ['null', null],
    // Text written as JSON twice: its value is a string, which must not be read as text again.
    ['a JSON string that holds the text of a valid record', JSON.stringify(readExampleText())],
    ['the same as bytes', new TextEncoder().encode(JSON.stringify(readExampleText()))],
  ])('is left unchecked: %s', async (_, record) => {
    const result = await verifyHistory(record, evidence, resolversFor(example, log));
    expectConsistent(result, evidence);
    expect(result.record.valid).toBe(false);
    expect(result).toMatchObject({ valid: false, complete: false, problems: [], proofs: [] });
    expect(result.commitment).toBeUndefined();
    expect(result.unchecked.map((entry) => entry.at).sort()).toEqual(['/commitment', '/proofs/0', '/proofs/1']);
  });

  it('is left unchecked when only the key set shows that the record is not the authority\'s', async () => {
    const sets = { ...readKeySets(), [AUTHORITY_KEYS]: { keys: [authorityKey(STRANGER).jwk] } };
    const result = await verifyHistory(example, evidence, resolversFor(example, log, sets));
    expect(result.record.problems.map((problem) => problem.rule)).toContain('R20');
    expectConsistent(result, evidence);
    expect(result.problems).toEqual([]);
    expect(result.unchecked).toHaveLength(3);
  });
});

describe('data from outside that cannot be had', () => {
  const evidence = { proofs: [latest.proof] };
  const full = resolversFor(example, log);

  it('leaves a proof unchecked without a key set', async () => {
    const { checkpoints: logOnly, did } = full;
    for (const resolvers of [{ did: did!, checkpoints: logOnly! }, { ...full, keySet: async () => undefined }]) {
      const result = await verifyHistory(example, evidence, resolvers);
      expectUnchecked(result, evidence);
      expect(result.unchecked[0]!.at).toBe('/proofs/0');
    }
  });

  it('leaves a proof unchecked without a log, and the record fully verified', async () => {
    for (const checkpointsResolver of [undefined, async () => undefined]) {
      const result = await verifyHistory(example, evidence, checkpointsResolver === undefined ? resolversFor(example) : { ...full, checkpoints: checkpointsResolver });
      expectUnchecked(result, evidence);
      expect(result.record.complete).toBe(true);
    }
  });

  it('tells a log without entries, which is an answer, from one that cannot be read', async () => {
    const result = await verifyHistory(example, evidence, { ...full, checkpoints: async () => [] });
    expectOnly(result, 'H7', evidence);
  });

  it('still reports what the proof itself shows', async () => {
    const proofs = [edited(latest.proof, (proof) => proof.path.reverse())];
    const result = await verifyHistory(example, { proofs });
    expectConsistent(result, { proofs });
    expect(rulesOf(result)).toEqual(['H4']);
  });

  const throwing = (value: unknown) => () => {
    throw value;
  };
  const unreadable = Object.defineProperty(new Error('x'), 'message', { get: throwing(new Error('the message cannot be read')) });

  it.each<[string, unknown]>([
    ['an Error', new Error('no network')],
    ['null', null],
    ['an object without a prototype', Object.create(null)],
    ['an Error whose message throws', unreadable],
  ])('takes a resolver that throws or rejects with %s as one that has no answer', async (_, value) => {
    for (const failing of [throwing(value) as unknown as () => Promise<undefined>, () => Promise.reject(value)]) {
      for (const resolvers of [
        { ...full, checkpoints: failing },
        { ...full, keySet: failing },
      ]) {
        const result = await verifyHistory(example, evidence, resolvers);
        expectUnchecked(result, evidence);
      }
    }
  });

  it.each<[string, unknown]>([
    ['null', null],
    ['a number', 42],
    ['a string', 'entries'],
    ['an object', { length: 1, 0: log[0] }],
    ['entries without a time', log.map(({ entry }) => ({ entry }))],
    ['an entry that is null', [null]],
    ['an entry that is a number', [...log, 7]],
    ['an entry that is the bare text', log.map(({ entry }) => entry)],
    ['a time that is no instant', log.map((item) => ({ ...item, loggedAt: 'yesterday' }))],
    ['a time with an offset', log.map((item) => ({ ...item, loggedAt: item.loggedAt.replace('Z', '+00:00') }))],
    ['a time finer than a millisecond', log.map((item) => ({ ...item, loggedAt: item.loggedAt.replace('Z', '.0001Z') }))],
    ['a time that does not exist', [...log, { ...log[3]!, loggedAt: '2026-11-31T00:00:00Z' }]],
    ['a time as a number', log.map((item) => ({ ...item, loggedAt: Date.parse(item.loggedAt) }))],
    ['a time whose getter throws', [...log, { entry: log[3]!.entry, get loggedAt() { return throwing(new Error('no time'))(); } }]],
    ['a list whose items cannot be read', new Proxy([...log], { get: throwing(new Error('no item')) })],
    // A parsed entry has lost its octets, and with them what decides whether it counts.
    ['a parsed entry', [...log.slice(0, 3), { ...log[3]!, entry: latest.signed }]],
    ['a parsed entry before good ones', [{ ...log[0]!, entry: checkpoints[0].signed }, ...log.slice(1)]],
    ['an entry without text', [...log, { loggedAt: log[3]!.loggedAt }]],
    ['an entry whose text is null', [...log, { ...log[3]!, entry: null }]],
    ['an entry whose text is a String object', [...log.slice(0, 3), { ...log[3]!, entry: Object(log[3]!.entry) as unknown }]],
    ['an entry whose text is a list of octets', [...log.slice(0, 3), { ...log[3]!, entry: [...Buffer.from(log[3]!.entry as string)] }]],
    ['an entry whose getter throws', [...log, { get entry() { return throwing(new Error('no entry'))(); }, loggedAt: log[3]!.loggedAt }]],
  ])('takes a log that answers with junk as one that cannot be read: %s', async (_, answer) => {
    const result = await verifyHistory(example, evidence, { ...full, checkpoints: async () => answer as LogEntry[] });
    expectUnchecked(result, evidence);
  });

  it.each<[string, string]>([
    ['empty text', ''],
    ['null', 'null'],
    ['a list', '[1,2]'],
    ['text that is not JSON', '{'],
    ['an unsigned checkpoint', jcs(latest.signed.checkpoint)],
    ['a proof', jcs(latest.proof)],
    ['the text of the entry as a JSON string', JSON.stringify(log[3]!.entry)],
    ['a lone surrogate', '"\ud800"'],
    ['text nested 50 000 deep', `${'['.repeat(50_000)}${']'.repeat(50_000)}`],
    ['text of 5 MB', jcs({ ...latest.signed, note: 'x'.repeat(5_000_000) })],
  ])('counts an entry that is no signed checkpoint as not recognized, and reads on: %s', async (_, text) => {
    for (const [name, form] of ENTRY_FORMS) {
      const entries = inForm([{ entry: text, loggedAt: AS_OF[0] }, ...log], form);
      const result = await verifyHistory(example, evidence, { ...full, checkpoints: listing(entries) });
      expectVerified(result, evidence);
      expect(verifiedProof(result), name).toMatchObject({ conflictingEntries: 0, unrecognizedEntries: 1 });
    }
  });

  it('counts an entry that is not UTF-8 as not recognized', async () => {
    const entry = Buffer.from(log[3]!.entry as string);
    const broken = Buffer.concat([entry.subarray(0, 40), Uint8Array.of(0xff), entry.subarray(40)]);
    const result = await verifyHistory(example, evidence, { ...full, checkpoints: listing([{ entry: broken, loggedAt: AS_OF[0] }, ...log]) });
    expect(verifiedProof(result)).toMatchObject({ conflictingEntries: 0, unrecognizedEntries: 1 });
  });

  it('calls the methods of a class instance on the instance', async () => {
    class Directory {
      readonly #sets = readKeySets();
      readonly #dids = didKeysOf(example);
      readonly #log = log;
      async keySet(uri: string) {
        return this.#sets[uri];
      }
      async did(url: string) {
        return this.#dids.get(url);
      }
      async checkpoints(authorityId: string) {
        return authorityId === AUTHORITY ? this.#log : undefined;
      }
    }
    expectVerified(await verifyHistory(example, evidence, new Directory()), evidence);
    expect((await verifyRecord(example, new Directory())).complete).toBe(true);
  });

  it('asks once for each key set and each authority, whatever the number of proofs', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const first = makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR });
    const second = makeCheckpoint(record, 2, '2026-10-27T00:00:00Z', { authorityId: SUCCESSOR });
    const entries = [...log, first.entry, second.entry];
    const keySet = vi.fn(keySetResolver(readKeySets()));
    const checkpointsResolver = vi.fn(logResolver(entries));
    const did = vi.fn(didResolver(didKeysOf(record)));
    const proofs = [checkpoints[0].proof, first.proof, latest.proof, second.proof];
    const result = await verifyHistory(record, { proofs }, { keySet, did, checkpoints: checkpointsResolver });
    expectVerified(result, { proofs });
    expect(keySet.mock.calls.map(([uri]) => uri).sort()).toEqual([AUTHORITY_KEYS, SUCCESSOR_KEYS].sort());
    expect(checkpointsResolver.mock.calls.map(([id]) => id).sort()).toEqual([AUTHORITY, SUCCESSOR].sort());
    expect(new Set(did.mock.calls.map(([url]) => url)).size).toBe(did.mock.calls.length);
  });

  it('checks the proof of one authority when the key set or the log of the other cannot be had', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const successor = makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR });
    const proofs = [latest.proof, successor.proof];
    const all = resolversFor(record, [...log, successor.entry]);
    for (const resolvers of [
      { ...all, checkpoints: async (id: string) => (id === AUTHORITY ? undefined : all.checkpoints!(id)) },
      { ...all, keySet: async (uri: string) => (uri === AUTHORITY_KEYS ? undefined : all.keySet!(uri)) },
    ]) {
      const result = await verifyHistory(record, { proofs }, resolvers);
      expectUnchecked(result, { proofs });
      expect(result.unchecked.map((entry) => entry.at)).toEqual(['/proofs/0']);
      expect(result.proofs.map((proof) => proof.at)).toEqual(['/proofs/1']);
    }
  });
});

describe('evidence that is not what it should be', () => {
  const fail = () => {
    throw new Error('cannot be read');
  };

  it('resolves for evidence that is no object', async () => {
    for (const evidence of [null, undefined, 42, 'evidence', []]) {
      const result = await verifyHistory(example, evidence as unknown as HistoryEvidence, resolversFor(example, log));
      expect(result.record.valid).toBe(true);
      expect(result.proofs).toEqual([]);
      expect(result.commitment).toBeUndefined();
      expect(rulesOf(result)).toEqual(['internal']);
      expect(result.valid).toBe(false);
      expect(result.complete).toBe(false);
    }
  });

  // With a type of `any`, as from JSON.parse, the compiler lets all of these through.
  it.each<[string, unknown]>([
    ['a proof', latest.proof],
    ['a list of proofs', [latest.proof]],
    ['a commitment', commitmentTo(example, 5)],
    ['a list with a commitment', [commitmentTo(example, 5)]],
    ['the text of the evidence', JSON.stringify({ proofs: [latest.proof] })],
    ['the bytes of the evidence', new TextEncoder().encode(JSON.stringify({ proofs: [latest.proof] }))],
    ['a proof under the name `proof`', { proof: [latest.proof] }],
    ['a commitment under the name of the asset\'s member', { record_commitment: commitmentTo(example, 5) }],
    ['one member too many', { proofs: [latest.proof], commitments: [] }],
    ['a member named by a symbol', { proofs: [latest.proof], [Symbol('commitment')]: commitmentTo(example, 5) }],
    ['a member that is not enumerable', Object.defineProperty({}, 'proof', { value: latest.proof })],
    ['members that it inherits', Object.create({ proofs: [latest.proof] })],
    ['a Map', new Map([['proofs', [latest.proof]]])],
    ['a promise of the evidence', Promise.resolve({ proofs: [latest.proof] })],
  ])('never takes for no evidence: %s', async (_, evidence) => {
    const result = await verifyHistory(example, evidence as HistoryEvidence, resolversFor(example, log));
    expect(rulesOf(result), describeResult(result)).toEqual(['internal']);
    expect(result.record.valid).toBe(true);
    expect([result.valid, result.complete]).toEqual([false, false]);
    expect(result.proofs).toEqual([]);
  });

  it('reads evidence without a prototype, and evidence with nothing in it', async () => {
    const bare = Object.assign(Object.create(null) as object, { proofs: [latest.proof] });
    expectVerified(await verifyHistory(example, bare, resolversFor(example, log)), { proofs: [latest.proof] });
    for (const evidence of [{}, { proofs: [] }, { commitment: undefined }]) {
      const result = await verifyHistory(example, evidence, resolversFor(example, log));
      expect([result.valid, result.complete, result.proofs.length, result.commitment]).toEqual([true, true, 0, undefined]);
    }
  });

  // Evidence that was given and could not be read must not look like evidence that was not given.
  it.each<[string, unknown]>([
    ['a commitment whose getter throws', Object.defineProperty({}, 'commitment', { get: fail, enumerable: true })],
    ['proofs whose getter throws', Object.defineProperty({}, 'proofs', { get: fail, enumerable: true })],
    ['proofs that are an object', { proofs: latest.proof }],
    ['proofs that are a string', { proofs: JSON.stringify([latest.proof]) }],
    ['proofs that are null', { proofs: null }],
    ['proofs whose items cannot be read', { proofs: new Proxy([latest.proof], { get: fail }) }],
  ])('does not pass over %s', async (_, evidence) => {
    const result = await verifyHistory(example, evidence as HistoryEvidence, resolversFor(example, log));
    expect(result.record.valid).toBe(true);
    expect(result.proofs).toEqual([]);
    expect(result.complete, describeResult(result)).toBe(false);
    expect(result.problems.length + result.unchecked.length).toBeGreaterThan(0);
  });

  it.each<[string, unknown]>([
    ['null', null],
    ['a number', 7],
    ['a list', []],
    ['an empty object', {}],
    ['text that is not JSON', '{"seq":'],
    ['empty text', ''],
  ])('reports H0 for a commitment and a proof that are %s', async (_, value) => {
    const evidence = { commitment: value, proofs: [value] };
    const result = await verifyExample(evidence);
    expectOnly(result, 'H0', evidence);
  });

  it('reports a problem for a commitment and a proof with a getter that throws', async () => {
    const commitment = Object.defineProperty({ digest: 'x' }, 'seq', { get: fail, enumerable: true });
    const proof = Object.defineProperty({ ...latest.proof }, 'leaf', { get: fail, enumerable: true });
    const evidence = { commitment, proofs: [proof, latest.proof] };
    const result = await verifyExample(evidence);
    expectConsistent(result, evidence);
    for (const rule of rulesOf(result)) expect(['H0', 'internal']).toContain(rule);
    expect(result.problems).toHaveLength(2);
    expect(result.proofs.map((entry) => entry.at)).toEqual(['/proofs/1']);
  });
});

// ---------------------------------------------------------------------------------------
// The rules, beyond the test vectors

describe('H0 and H1 on a commitment', () => {
  const good = commitmentTo(example, 5);

  it.each<[string, unknown]>([
    ['seq 0', { ...good, seq: 0 }],
    ['a seq that is no integer', { ...good, seq: 5.5 }],
    ['a seq beyond 2^53 - 1', { ...good, seq: 2 ** 53 }],
    ['a seq as a string', { ...good, seq: '5' }],
    ['no seq', { digest: good.digest }],
    ['no digest', { seq: 5 }],
    ['a digest with padding', { ...good, digest: `${good.digest}=` }],
    ['a digest in hexadecimal', { ...good, digest: Buffer.from(good.digest, 'base64url').toString('hex') }],
    ['a duplicate member name, as text', `{"seq":4,"seq":5,"digest":"${good.digest}"}`],
  ])('H0: %s', async (_, commitment) => {
    expectOnly(await verifyExample({ commitment }), 'H0', { commitment });
  });

  it('H1: a seq one beyond the last event, and the largest there can be', async () => {
    for (const seq of [8, Number.MAX_SAFE_INTEGER]) {
      const commitment = { ...good, seq };
      expectOnly(await verifyExample({ commitment }), 'H1', { commitment });
    }
  });
});

describe('H0 on a proof', () => {
  const signature = (proof: HistoryProof) => proof.signed_checkpoint.signature;

  it.each<[string, (proof: HistoryProof) => void]>([
    ['another profile', (proof) => (proof.profile = example.profile)],
    ['no path', (proof) => delete (proof as Partial<HistoryProof>).path],
    ['a path of 257 hashes', (proof) => (proof.path = Array.from({ length: 257 }, () => base64url(randomBytes(32))))],
    ['a hash of 31 octets in the path', (proof) => (proof.path[0] = base64url(randomBytes(31)))],
    ['a salt of 15 octets', (proof) => (proof.leaf.salt = base64url(randomBytes(15)))],
    ['a salt of 65 octets', (proof) => (proof.leaf.salt = base64url(randomBytes(65)))],
    ['a salt of 25 characters, which no octets have', (proof) => (proof.leaf.salt = 'A'.repeat(25))],
    ['checkpoint number 0', (proof) => (proof.signed_checkpoint.checkpoint.number = 0)],
    ['an as_of that does not exist', (proof) => (proof.signed_checkpoint.checkpoint.as_of = '2026-09-31T00:00:00Z')],
    ['an as_of with an offset', (proof) => (proof.signed_checkpoint.checkpoint.as_of = '2026-10-24T00:00:00+00:00')],
    ['a time-stamp token on the signature', (proof) => Object.assign(signature(proof), { timestamp_token: 'MAA=' })],
    ['a key binding on the signature', (proof) => Object.assign(signature(proof), { key_binding: { method: 'did' } })],
    ['a private key', (proof) => Object.assign(signature(proof).jwk, { d: 'AAAA' })],
    ['a jwk that also says what it is for', (proof) => Object.assign(signature(proof).jwk, { use: 'sig' })],
    ['a jwk that also has its kid', (proof) => Object.assign(signature(proof).jwk, { kid: signature(proof).kid })],
    ['an Ed25519 key of 33 octets', (proof) => (signature(proof).jwk = { ...signature(proof).jwk, x: base64url(randomBytes(33)) })],
    ['a record_uri of 2049 characters', (proof) => (proof.leaf.record_uri = proof.leaf.record_uri.padEnd(2049, 'x'))],
    ['an authority_id of 2049 characters', ({ signed_checkpoint: { checkpoint } }) => (checkpoint.authority_id = `${AUTHORITY}/`.padEnd(2049, 'x'))],
    ['a signer of 2049 characters', (proof) => (signature(proof).signer = `${AUTHORITY}/`.padEnd(2049, 'x'))],
    ['a signature value of 8193 characters', (proof) => (signature(proof).value = signature(proof).value.padStart(8193, 'A'))],
    ['a lone surrogate in record_uri', (proof) => (proof.leaf.record_uri += '\ud800')],
    ['a digest of the leaf that is not canonical', (proof) => (proof.leaf.digest = otherPadBits(proof.leaf.digest))],
    ['a root that is not canonical', ({ signed_checkpoint: { checkpoint } }) => (checkpoint.root = otherPadBits(checkpoint.root))],
    ['a kid that is not canonical', (proof) => (signature(proof).kid = otherPadBits(signature(proof).kid))],
    [
      'a protected header that is not canonical',
      (proof) => {
        // A header of 100 octets, since one of a multiple of three has no unused bits.
        const signed = signCheckpoint(proof.signed_checkpoint.checkpoint, { header: headerOf(authorityKey(AUTHORITY), 100) });
        const [header, , value] = signed.signature.value.split('.') as [string, string, string];
        signed.signature.value = `${otherPadBits(header)}..${value}`;
        proof.signed_checkpoint = signed;
      },
    ],
    ['a key coordinate that is not canonical', (proof) => (signature(proof).jwk = { ...signature(proof).jwk, x: otherPadBits(signature(proof).jwk['x'] as string) })],
  ])('%s', async (_, edit) => {
    const proof = edited(latest.proof, edit);
    for (const form of [proof, JSON.stringify(proof)]) {
      const evidence = { proofs: [form] };
      const result = await verifyExample(evidence);
      expectConsistent(result, evidence);
      expect(rulesOf(result), describeResult(result)).toContain('H0');
    }
  });

  it('a number beyond the range of a double, which only the text shows', async () => {
    const proofs = [JSON.stringify(latest.proof).replace('"number":4', '"number":1E400')];
    expect(proofs[0]).toContain('1E400');
    expectOnly(await verifyExample({ proofs }), 'H0', { proofs });
  });

  it('a byte order mark before the text', async () => {
    const proofs = [`﻿${JSON.stringify(latest.proof)}`];
    expectOnly(await verifyExample({ proofs }), 'H0', { proofs });
  });

  it('accepts a salt of 16 and of 64 octets', async () => {
    for (const octets of [16, 64]) {
      const leaf = leafOf(example, 7, randomBytes(octets));
      const made = madeOf(leaf, [], leafHash(leaf), 4, AS_OF[3]);
      expectVerified(await verifyExample({ proofs: [made.proof] }, [...log.slice(0, 3), made.entry]), { proofs: [made.proof] });
    }
  });

  it('does not ask that the proof is in its RFC 8785 form, as it does of an entry', async () => {
    const text = JSON.stringify(latest.proof, null, 2).replace('"seq": 7', '"s\\u0065q": 7.0');
    const proofs = [`\n${text}\n`];
    expectVerified(await verifyExample({ proofs }), { proofs });
  });

  it('does not read a string in JSON text as text again', async () => {
    const evidence = { commitment: JSON.stringify(JSON.stringify(commitmentTo(example, 5))), proofs: [JSON.stringify(JSON.stringify(latest.proof))] };
    expectOnly(await verifyExample(evidence), 'H0', evidence);
  });
});

describe('H2 and an older response', () => {
  it('is H2 for a proof of another record, also when its leaf names an event beyond the response', async () => {
    // "A leaf that names another record fails H2 at once."
    const older = readVectorRecord('history/records/older-response.json');
    const other = readVectorRecord('history/records/another-record.json');
    const made = makeCheckpoint(other, 4, AS_OF[3]);
    const proofs = [made.proof];
    expect(made.proof.leaf.seq).toBeGreaterThan(older.state.events.length);
    expectOnly(await verifyHistory(older, { proofs }, resolversFor(older, [made.entry])), 'H2', { proofs });
  });

  it('does not excuse a commitment beyond the last event', async () => {
    const older = readVectorRecord('history/records/older-response.json');
    const commitment = commitmentTo(example, 7);
    expectOnly(await verifyHistory(older, { commitment }, resolversFor(older, log)), 'H1', { commitment });
  });
});

describe('H4: only the tree of the specification leads to the root', () => {
  const others = neighbours();
  const leaf = leafOf(example, 7);

  async function outcome(proofLeaf: Leaf, path: string[], root: Uint8Array): Promise<string[]> {
    const made = madeOf(proofLeaf, path, root, 4, AS_OF[3]);
    const result = await verifyExample({ proofs: [made.proof] }, [...log.slice(0, 3), made.entry]);
    expectConsistent(result, { proofs: [made.proof] });
    return rulesOf(result);
  }

  it('accepts the leaf with its path', async () => {
    const tree = buildTree([leaf, ...others]);
    expect(await outcome(leaf, tree.paths.get(leaf.record_uri)!, tree.root)).toEqual([]);
  });

  it('rejects a leaf with another salt, and a path without the child of the root', async () => {
    const tree = buildTree([leaf, ...others]);
    const path = tree.paths.get(leaf.record_uri)!;
    expect(await outcome({ ...leaf, salt: base64url(randomBytes(16)) }, path, tree.root)).toEqual(['H4']);
    expect(await outcome(leaf, path.slice(0, -1), tree.root)).toEqual(['H4']);
  });

  it('rejects a leaf hashed without the octet 0x00, or as an inner node', async () => {
    // Without the octet, an inner node could be passed off as a leaf.
    for (const prefix of [[], [1]]) {
      const tree = buildTree([leaf, ...others], undefined, (item) => {
        const text = new TextEncoder().encode(JSON.stringify({ digest: item.digest, record_uri: item.record_uri, salt: item.salt, seq: item.seq }));
        return createHash('sha256').update(Uint8Array.from(prefix)).update(text).digest();
      });
      expect(await outcome(leaf, tree.paths.get(leaf.record_uri)!, tree.root)).toEqual(['H4']);
    }
  });

  it('rejects a path in which every sibling stands on the other side', async () => {
    const path = buildTree([leaf, ...others]).paths.get(leaf.record_uri)!;
    const index = indexOf(leaf.record_uri);
    const flipped = path.reduce<Buffer>((hash, item, i) => {
      const sibling = Buffer.from(item, 'base64url');
      return bitOf(index, path.length - 1 - i) === 1 ? nodeHash(hash, sibling) : nodeHash(sibling, hash);
    }, leafHash(leaf));
    expect(await outcome(leaf, path, flipped)).toEqual(['H4']);
  });
});

describe('H5 and H6', () => {
  async function outcome(signed: SignedCheckpoint, resolvers = resolversFor(example, log)): Promise<string[]> {
    const proofs = [{ ...latest.proof, signed_checkpoint: signed }];
    const result = await verifyHistory(example, { proofs }, resolvers);
    expectConsistent(result, { proofs });
    return rulesOf(result);
  }
  const { checkpoint } = latest.signed;

  it('H5: an authority id in another spelling of the same origin', async () => {
    for (const authorityId of ['https://authority.example/', 'https://AUTHORITY.example', 'https://authority.example:443']) {
      const made = makeCheckpoint(example, 4, AS_OF[3], { authorityId, key: authorityKey(AUTHORITY) });
      const result = await verifyHistory(example, { proofs: [made.proof] }, { ...resolversFor(example), checkpoints: async () => [made.entry] });
      expect(rulesOf(result), authorityId).toContain('H5');
    }
  });

  it('accepts every algorithm of the profile under a key that the key set lists', async () => {
    for (const alg of ['Ed25519', 'ES256', 'ES384', 'PS256', 'ML-DSA-65'] as const) {
      const key = newKey(alg);
      const made = makeCheckpoint(example, 4, AS_OF[3], { key });
      const result = await verifyHistory(example, { proofs: [made.proof] }, resolversFor(example, [...log.slice(0, 3), made.entry], keySetsWithKey(key.jwk)));
      expectVerified(result, { proofs: [made.proof] });
      expect(verifiedProof(result)).toMatchObject({ alg, quantumResistant: alg === 'ML-DSA-65' });
    }
  });

  it('H6: a signature over the digest of another checkpoint, or another time', async () => {
    expect(await outcome(signCheckpoint(checkpoint, { statement: (right) => ({ ...right, digest: digest(checkpoints[2].signed.checkpoint) }) }))).toEqual(['H6']);
    expect(await outcome(signCheckpoint(checkpoint, { statement: (right) => ({ ...right, signed_at: '2026-10-24T00:00:11Z' }) }))).toEqual(['H6']);
  });

  it('H6: a protected header that is not exactly the profile\'s', async () => {
    const { kid } = authorityKey(AUTHORITY);
    for (const header of [
      { alg: 'Ed25519', kid },
      { alg: 'Ed25519', b64: false, crit: ['b64'], kid, typ: 'JOSE' },
      { alg: 'EdDSA', b64: false, crit: ['b64'], kid },
      { alg: 'Ed25519', b64: false, crit: ['b64'], kid: authorityKey(STRANGER).kid },
    ]) {
      expect(await outcome(signCheckpoint(checkpoint, { header: JSON.stringify(header) }))).toEqual(['H6']);
    }
  });

  it('H6: an algorithm that does not fit the key', async () => {
    const signed = signCheckpoint(checkpoint, { key: { ...authorityKey(AUTHORITY), alg: 'ES256', privateKey: newKey('ES256').privateKey } });
    expect(signed.signature).toMatchObject({ alg: 'ES256', jwk: { kty: 'OKP' } });
    expect(await outcome(signed)).toEqual(['H6']);
  });

  it('accepts a protected header with white space, which JSON allows', async () => {
    expect(await outcome(signCheckpoint(checkpoint, { header: ` ${headerOf(authorityKey(AUTHORITY), 300)}` }))).toEqual([]);
  });

  it('H6: a kid that is not the thumbprint of the jwk', async () => {
    const stranger = signCheckpoint(checkpoint, { key: { ...authorityKey(STRANGER), kid: authorityKey(AUTHORITY).kid } });
    expect(await outcome(stranger)).toEqual(['H6']);
  });

  it('H6: a key of the key set that may not verify signatures, or is listed under another kid', async () => {
    const key = newKey('Ed25519');
    const signed = signCheckpoint(checkpoint, { key });
    const listed = (entry: Jwk) => resolversFor(example, log, keySetsWithKey(entry));
    expect(await outcome(signed, listed(key.jwk))).toEqual([]);
    expect(await outcome(signed, listed({ ...key.jwk, kid: key.kid, use: 'sig', key_ops: ['verify'] }))).toEqual([]);
    for (const entry of [{ use: 'enc' }, { key_ops: ['sign'] }, { kid: 'key-1' }]) {
      expect(await outcome(signed, listed({ ...key.jwk, ...entry })), JSON.stringify(entry)).toEqual(['H6']);
    }
  });

  it('H6: after a hand-over, the old authority\'s checkpoint under a key that only the new one lists', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const proofs = [{ ...latest.proof, signed_checkpoint: signCheckpoint(checkpoint, { key: authorityKey(SUCCESSOR) }) }];
    const result = await verifyHistory(record, { proofs }, resolversFor(record, log));
    expectOnly(result, 'H6', { proofs });
  });
});

describe('H7: which entries of the log count', () => {
  const evidence = { proofs: [latest.proof] };
  const before = log.slice(0, 3);

  it('a second checkpoint for the same instant does not', async () => {
    const twin = makeCheckpoint(example, 5, plus(AS_OF[3], 0));
    expectOnly(await verifyExample({ proofs: [twin.proof] }, [...log, twin.entry]), 'H7', { proofs: [twin.proof] });
    const later = makeCheckpoint(example, 5, plus(AS_OF[3], 1));
    expectVerified(await verifyExample({ proofs: [later.proof] }, [...log, later.entry]), { proofs: [later.proof] });
  });

  it('a lower number that no entry has taken does, at a later instant', async () => {
    const entries = [logged(signCheckpoint(newCheckpoint(9, AS_OF[2]))), log[3]!];
    const result = await verifyExample(evidence, entries);
    expectVerified(result, evidence);
    expect(verifiedProof(result)).toMatchObject({ number: 4, previousAsOf: AS_OF[2], conflictingEntries: 0 });
  });

  const right = log[3]!.entry as string;
  const value = latest.signed as unknown as Record<string, unknown>;
  it.each<[string, string]>([
    ['with white space', JSON.stringify(JSON.parse(right), null, 1)],
    ['with one space', right.replace(':', ': ')],
    ['followed by a line break', `${right}\n`],
    ['after a space', ` ${right}`],
    ['after a byte order mark', `\ufeff${right}`],
    ['with its members in another order', `{"signature":${jcs(value['signature'])},"checkpoint":${jcs(value['checkpoint'])}}`],
    ['with the number written 4.0', right.replace('"number":4,', '"number":4.0,')],
    ['with the number written 4e0', right.replace('"number":4,', '"number":4e0,')],
    ['with a duplicate member name', right.replace('"number":4,', '"number":3,"number":4,')],
    ['with the same member twice', right.replace('"number":4,', '"number":4,"number":4,')],
    ['with an escape', right.replace('"number"', '"\\u006eumber"')],
    ['with an escaped slash', right.replace('https://', 'https:\\/\\/')],
    ['twice', `${right}${right}`],
    ['with an unknown member', jcs({ ...value, note: 'x' })],
    ['with an unknown member of the jwk', jcs(edited(latest.signed, (copy) => Object.assign(copy.signature.jwk, { use: 'sig' })))],
    ['with a signature that is not canonical base64url', jcs(edited(latest.signed, (copy) => (copy.signature.value = otherPadBits(copy.signature.value))))],
    // Signed as it is, so that only H0 on the root stands in its way.
    ['with a signed root that is not canonical base64url', jcs(signCheckpoint(edited(latest.signed.checkpoint, (copy) => (copy.root = otherPadBits(copy.root)))))],
  ])('an entry does not whose octets are not the RFC 8785 form of a signed checkpoint: %s', async (_, text) => {
    expect(text).not.toBe(right);
    for (const [name, form] of ENTRY_FORMS) {
      const at = log[3]!.loggedAt;
      const alone = inForm([...before, { entry: text, loggedAt: at }], form);
      const full = resolversFor(example);
      expectOnly(await verifyHistory(example, evidence, { ...full, checkpoints: listing(alone) }), 'H7', evidence);
      // It takes nothing from the right entry after it, and is not held against the authority.
      const followed = await verifyHistory(example, evidence, { ...full, checkpoints: listing([...alone, ...inForm([log[3]!], form)]) });
      expect(verifiedProof(followed), name).toMatchObject({ conflictingEntries: 0, unrecognizedEntries: 1 });
    }
  });

  it('as_of may lie ahead of the log\'s time by the skew that LIMITS documents, and no more', async () => {
    const at = (ahead: number) => [...before, logged(latest.signed, plus(AS_OF[3], -ahead))];
    expectVerified(await verifyExample(evidence, at(LIMITS.logSkewMs)), evidence);
    expectOnly(await verifyExample(evidence, at(LIMITS.logSkewMs + 1)), 'H7', evidence);
  });

  it('does not care how late the log added it, as long as nothing later counts before it', async () => {
    const result = await verifyExample(evidence, [...before, logged(latest.signed, '2031-01-01T00:00:00Z')]);
    expectVerified(result, evidence);
    expect(verifiedProof(result).loggedAt).toBe('2031-01-01T00:00:00Z');
  });

  it('accepts equal log times, and no decrease anywhere in the log, not even among a stranger\'s entries', async () => {
    const at = log[3]!.loggedAt;
    expectVerified(await verifyExample(evidence, [...before, logged(latest.signed, at), logged(signCheckpoint(newCheckpoint(5, plus(AS_OF[3], 1000))), at)]), evidence);
    const stranger = signCheckpoint(newCheckpoint(8, AS_OF[3]), { key: authorityKey(STRANGER) });
    expectUnchecked(await verifyExample(evidence, [...log, logged(stranger, '2026-10-30T00:00:00Z'), logged(stranger, '2026-10-29T00:00:00Z')]), evidence);
  });
});

// ---------------------------------------------------------------------------------------
// Attacks, from beginning to end

describe('attack: the authority rewrites the history after a checkpoint', () => {
  // The withdrawal was recorded on 22 October and checkpoint 4 of 24 October holds it. Then the
  // authority deletes the withdrawal and signs the record again.
  const rewritten = withoutWithdrawal();
  const resolvers = (entries: readonly LogEntry[]) => resolversFor(rewritten, entries);

  it('the record alone shows nothing', async () => {
    const result = await verifyRecord(rewritten, resolversFor(rewritten));
    expect(result.valid).toBe(true);
    expect(result.complete).toBe(true);
  });

  it('an old commitment and the old proof show it', async () => {
    const commitment = commitmentTo(example, 7);
    expectOnly(await verifyHistory(rewritten, { commitment }, resolvers(log)), 'H1', { commitment });
    expectOnly(await verifyHistory(rewritten, { proofs: [latest.proof] }, resolvers(log)), 'H2', { proofs: [latest.proof] });
  });

  it('a new leaf under the old checkpoint does not lead to its root', async () => {
    const proofs = [{ ...latest.proof, leaf: leafOf(rewritten, 6) }];
    expectOnly(await verifyHistory(rewritten, { proofs }, resolvers(log)), 'H4', { proofs });
  });

  it('a new checkpoint for the same time comes too late to count', async () => {
    const forged = makeCheckpoint(rewritten, 4, AS_OF[3]);
    const late = logged(forged.signed, '2026-11-15T00:00:00Z');
    const proofs = [forged.proof];
    expectOnly(await verifyHistory(rewritten, { proofs }, resolvers([...log, late])), 'H7', { proofs });
  });

  it('a later checkpoint verifies, but shows that it is not the one for the time in question', async () => {
    const later = makeCheckpoint(rewritten, 5, '2026-11-15T00:00:00Z');
    const result = await verifyHistory(rewritten, { proofs: [later.proof] }, resolvers([...log, later.entry]));
    expectVerified(result, { proofs: [later.proof] });
    // For T = 23 October the checkpoint to use is the first at or after T. This one is not: T is
    // not after `previousAsOf`.
    const { previousAsOf, asOf } = verifiedProof(result);
    expect(previousAsOf).toBe(AS_OF[3]);
    const usableFor = (t: string) => Date.parse(previousAsOf!) < Date.parse(t) && Date.parse(t) <= Date.parse(asOf);
    expect(usableFor('2026-10-23T00:00:00Z')).toBe(false);
    expect(usableFor('2026-10-25T00:00:00Z')).toBe(true);
  });

  it('dating the response back only gets the proof left unchecked, never verified', async () => {
    const older = readVectorRecord('history/records/older-response.json');
    const proofs = [latest.proof];
    expectUnchecked(await verifyHistory(older, { proofs }, resolversFor(older, log)), { proofs });

    // The consumer resolves the record again and takes nothing until it gets a response dated
    // after the checkpoint. There the missing event shows.
    expect(Date.parse(older.state.as_of)).toBeLessThan(Date.parse(AS_OF[3]));
    expect(Date.parse(rewritten.state.as_of)).toBeGreaterThan(Date.parse(AS_OF[3]));
    expectOnly(await verifyHistory(rewritten, { proofs }, resolvers(log)), 'H2', { proofs });
  });
});

describe('attack: the authority adds an event with an earlier date', () => {
  const evidence = { proofs: [latest.proof] };

  it('is seen at the checkpoint that should have held the event', async () => {
    const backdated = withCorrection(example, '2026-10-23T09:00:00Z');
    const result = await verifyHistory(backdated, evidence, resolversFor(backdated, log));
    expect(result.record.valid).toBe(true);
    expectOnly(result, 'H3', evidence);
    expect(result.problems[0]!.at.startsWith('/proofs/0')).toBe(true);
  });

  it('is not held against the authority when the event has its true date', async () => {
    const honest = withCorrection(example, '2026-10-25T09:00:00Z');
    const result = await verifyHistory(honest, evidence, resolversFor(honest, log));
    expectVerified(result, evidence);
    expect(verifiedProof(result)).toMatchObject({ seq: 7, laterEvents: 1 });
  });

  it('cannot pass with a leaf that leaves the event out', async () => {
    const backdated = withCorrection(example, '2026-10-23T09:00:00Z');
    expect(headSeq(backdated, AS_OF[3])).toBe(8);
    const made = makeCheckpoint(backdated, 5, '2026-10-25T00:00:00Z', { seq: 7 });
    const proofs = [made.proof];
    expectOnly(await verifyHistory(backdated, { proofs }, resolversFor(backdated, [...log, made.entry])), 'H3', { proofs });
  });
});

describe('attack: two faces under one root', () => {
  // The authority wants one checkpoint under which it can show one history to the participant and
  // another to a consumer. It puts a second leaf for the record into the tree.
  const rewritten = withoutWithdrawal();
  const honest = leafOf(example, 7);
  const second = leafOf(rewritten, 6);
  const others = neighbours(6);

  it('shows the second leaf wherever it is put: only the place of the index leads to the root', async () => {
    const plain = buildTree([honest, ...others]);
    for (const victim of others) {
      // The second leaf stands where the leaf of another record belongs.
      const tree = buildTree([honest, ...others], undefined, (leaf) => leafHash(leaf === victim ? second : leaf));
      expect(tree.root.equals(plain.root)).toBe(false);
      const good = madeOf(honest, tree.paths.get(honest.record_uri)!, tree.root, 4, AS_OF[3]);
      expectVerified(await verifyExample({ proofs: [good.proof] }, [good.entry]), { proofs: [good.proof] });

      const path = tree.paths.get(victim.record_uri)!;
      expect(foldPath(victim.record_uri, leafHash(second), path).equals(tree.root)).toBe(true);
      const bad = madeOf(second, path, tree.root, 4, AS_OF[3], { signedAt: good.signed.signature.signed_at });
      expect(bad.signed.checkpoint).toEqual(good.signed.checkpoint);
      const result = await verifyHistory(rewritten, { proofs: [bad.proof] }, resolversFor(rewritten, [good.entry]));
      expectOnly(result, 'H4', { proofs: [bad.proof] });
    }
  });

  it('cannot hang both leaves below the place of the index', async () => {
    // Both leaves as children of one node at the record's place: only the side of the index counts.
    const pairs = [
      [honest, second],
      [second, honest],
    ] as const;
    for (const [left, right] of pairs) {
      const root = nodeHash(leafHash(left), leafHash(right));
      const proofs = [left, right].map((leaf) => madeOf(leaf, [base64url(leafHash(leaf === left ? right : left))], root, 4, AS_OF[3]));
      const outcomes = await Promise.all(
        proofs.map((made) => {
          const record = made.proof.leaf === honest ? example : rewritten;
          return verifyHistory(record, { proofs: [made.proof] }, resolversFor(record, [made.entry]));
        }),
      );
      expect(outcomes.map((result) => rulesOf(result)).sort()).toEqual([[], ['H4']]);
    }
  });
});

describe('attack: a checkpoint slipped in for an earlier instant', () => {
  it('does not count, and shows in every later proof as a conflicting entry', async () => {
    const rewritten = withoutWithdrawal();
    // It names an instant between checkpoints 3 and 4 and a number that nobody has used.
    const slipped = makeCheckpoint(rewritten, 5, '2026-10-23T00:00:00Z');
    const entries = [...log, logged(slipped.signed, '2026-10-25T00:00:00Z')];
    const result = await verifyHistory(rewritten, { proofs: [slipped.proof] }, resolversFor(rewritten, entries));
    expectOnly(result, 'H7', { proofs: [slipped.proof] });

    const next = makeCheckpoint(example, 5, '2026-10-26T00:00:00Z');
    const honest = await verifyExample({ proofs: [next.proof] }, [...entries, next.entry]);
    expect(verifiedProof(honest)).toMatchObject({ number: 5, previousAsOf: AS_OF[3], conflictingEntries: 1 });
  });

  it('counts when the log has nothing later yet: the log time tells how late it was', async () => {
    const entries = [...log.slice(0, 2), logged(checkpoints[2].signed, '2026-11-20T00:00:00Z')];
    const result = await verifyExample({ proofs: [checkpoints[2].proof] }, entries);
    expect(verifiedProof(result)).toMatchObject({ asOf: AS_OF[2], loggedAt: '2026-11-20T00:00:00Z' });
  });
});

describe('attack: a checkpoint is replaced behind an entry that is hard to read', () => {
  // The authority logs checkpoint 4 in a form that some verifiers may stumble over and shows its
  // proof to one consumer. Later it logs another checkpoint 4, for a rewritten history, and shows
  // that to another. "The first one stands": which entry is the first must follow from the octets
  // of the log, for every verifier, and however the resolver hands them over.
  const first = makeCheckpoint(example, 4, AS_OF[3]);
  const rewritten = withoutWithdrawal();
  const replacement = makeCheckpoint(rewritten, 4, '2026-10-25T00:00:00Z');

  /** Which of the two proofs verifies when `text` stands in the log for the first checkpoint. */
  async function standing(text: string): Promise<'first' | 'replacement'> {
    const outcomes = new Set<'first' | 'replacement'>();
    for (const [name, form] of ENTRY_FORMS) {
      const entries = inForm([...log.slice(0, 3), { entry: text, loggedAt: first.entry.loggedAt }, replacement.entry], form);
      const resolvers = { ...resolversFor(example), checkpoints: listing(entries) };
      const proofs = { first: [first.proof], replacement: [replacement.proof] };
      const shown = {
        first: await verifyHistory(example, { proofs: proofs.first }, resolvers),
        replacement: await verifyHistory(rewritten, { proofs: proofs.replacement }, resolvers),
      };
      // Exactly one of them, and the other is called false, not left open.
      const [winner, loser] = shown.first.valid ? (['first', 'replacement'] as const) : (['replacement', 'first'] as const);
      expectVerified(shown[winner], { proofs: proofs[winner] });
      expectOnly(shown[loser], 'H7', { proofs: proofs[loser] });
      expect(verifiedProof(shown[winner]), name).toMatchObject(
        winner === 'first' ? { conflictingEntries: 1, unrecognizedEntries: 0 } : { conflictingEntries: 0, unrecognizedEntries: 1 },
      );
      outcomes.add(winner);
    }
    expect(outcomes.size).toBe(1);
    return [...outcomes][0]!;
  }

  const right = first.entry.entry as string;
  const key = authorityKey(AUTHORITY);
  const { checkpoint } = first.signed;
  /** The entry with its protected header padded so that `signature.value` has `length` characters. */
  const withValueOf = (length: number) => {
    // Two dots and the 86 characters of an Ed25519 signature; four characters hold three octets.
    const signed = signCheckpoint(checkpoint, { header: headerOf(key, ((length - 88) / 4) * 3) });
    expect(signed.signature.value).toHaveLength(length);
    return jcs(signed);
  };
  const withJwkMember = (length: number) => jcs(edited(first.signed, (signed) => Object.assign(signed.signature.jwk, { note: 'x'.repeat(length) })));
  const withSigner = (length: number) => jcs(signCheckpoint(checkpoint, { signer: `${AUTHORITY}/`.padEnd(length, 'x') }));
  const withSpaces = (length: number) => right.replace(':', `:${' '.repeat(length - right.length)}`);

  it.each<[string, () => string]>([
    ['as it should be', () => right],
    ['with a padded protected header', () => withValueOf(1000)],
    ['with a protected header padded to the longest value there can be', () => withValueOf(8192)],
  ])('the first one stands when its entry is %s', async (_, text) => {
    expect(await standing(text())).toBe('first');
  });

  // These are no signed checkpoints, for anyone: the schema or the RFC 8785 form rules them out.
  // So the entry never stood for a checkpoint, its proof fails H7 from the first day, and the
  // second entry is the first that counts.
  it.each<[string, () => string]>([
    ['with a short additional member in the jwk', () => withJwkMember(1)],
    ['with an additional member that takes it past the limit', () => withJwkMember(LIMITS.logEntryBytes)],
    ['with an additional member of 5 MB', () => withJwkMember(5_000_000)],
    ['with one space', () => withSpaces(right.length + 1)],
    ['with white space up to the limit', () => withSpaces(LIMITS.logEntryBytes)],
    ['with white space past the limit', () => withSpaces(LIMITS.logEntryBytes + 1)],
    ['with a protected header padded past the longest value', () => withValueOf(8196)],
    ['with a protected header padded past the limit', () => withValueOf(LIMITS.logEntryBytes + 88)],
    ['with the longest signer there can be, which is not the authority', () => withSigner(2048)],
    ['with a signer longer than that', () => withSigner(2049)],
    ['with a signer past the limit', () => withSigner(LIMITS.logEntryBytes)],
  ])('the second one is the first that counts when the entry before it is %s', async (_, text) => {
    expect(await standing(text())).toBe('replacement');
  });

  it('the first one stands for an authority with the longest id there can be', async () => {
    const id = `${AUTHORITY}/`.padEnd(2048, 'x');
    const record = withAuthorityId(id);
    const forged = withoutWithdrawal(record);
    const options = { authorityId: id, key: authorityKey(id) };
    const made = makeCheckpoint(record, 4, AS_OF[3], { ...options, header: headerOf(options.key, 6078) });
    expect(made.signed.signature.value).toHaveLength(8192);
    const second = makeCheckpoint(forged, 4, '2026-10-25T00:00:00Z', options);
    for (const [, form] of ENTRY_FORMS) {
      const resolvers = resolversFor(record, inForm([made.entry, second.entry], form), keySetsWithKey(options.key.jwk));
      expectVerified(await verifyHistory(record, { proofs: [made.proof] }, resolvers), { proofs: [made.proof] });
      expectOnly(await verifyHistory(forged, { proofs: [second.proof] }, resolvers), 'H7', { proofs: [second.proof] });
    }
  });

  it('an authority with a longer id has no checkpoint that counts', async () => {
    const id = `${AUTHORITY}/`.padEnd(2049, 'x');
    const record = withAuthorityId(id);
    const made = makeCheckpoint(record, 4, AS_OF[3], { authorityId: id, key: authorityKey(id) });
    const result = await verifyHistory(record, { proofs: [made.proof] }, resolversFor(record, [made.entry], keySetsWithKey(authorityKey(id).jwk)));
    expect(result.record.valid, describeResult(result)).toBe(true);
    expectOnly(result, 'H0', { proofs: [made.proof] });
  });
});

// Not prevented: the specification says so ("What this does not show").
describe('not prevented: a change of the key set, and different cut-offs', () => {
  const forged = withoutWithdrawal(example);

  it('a key that is added brings in its earlier entry, which displaces the one that counted', async () => {
    const [first, second] = [newKey('Ed25519'), newKey('Ed25519')];
    const honest = makeCheckpoint(example, 4, AS_OF[3], { key: first });
    const rewritten = makeCheckpoint(forged, 4, AS_OF[3], { key: second });
    const entries = [rewritten.entry, honest.entry];
    const check = (record: ConsentRecord, made: Made, keys: SigningKey[]) => {
      const jwks = [authorityKey(AUTHORITY), ...keys].map((key) => key.jwk);
      return verifyHistory(record, { proofs: [made.proof] }, resolversFor(record, entries, { ...readKeySets(), [AUTHORITY_KEYS]: { keys: jwks } }));
    };
    const before = await check(example, honest, [first]);
    expectVerified(before, { proofs: [honest.proof] });
    expect(verifiedProof(before)).toMatchObject({ unrecognizedEntries: 1, conflictingEntries: 0 });
    expectOnly(await check(example, honest, [first, second]), 'H7', { proofs: [honest.proof] });
    const after = await check(forged, rewritten, [first, second]);
    expectVerified(after, { proofs: [rewritten.proof] });
    expect(verifiedProof(after)).toMatchObject({ unrecognizedEntries: 0, conflictingEntries: 1 });
  });

  it('a consumer that leaves out an algorithm sees the next entry count', async () => {
    const [classical, quantum] = [newKey('Ed25519'), newKey('ML-DSA-65')];
    const honest = makeCheckpoint(example, 4, AS_OF[3], { key: classical });
    const rewritten = makeCheckpoint(forged, 4, AS_OF[3], { key: quantum });
    const sets = { ...readKeySets(), [AUTHORITY_KEYS]: { keys: [authorityKey(AUTHORITY), classical, quantum].map((key) => key.jwk) } };
    const check = (record: ConsentRecord, made: Made, entries: LogEntry[]) => verifyHistory(record, { proofs: [made.proof] }, resolversFor(record, entries, sets));
    const all = [honest.entry, rewritten.entry];
    expectVerified(await check(example, honest, all), { proofs: [honest.proof] });
    expectOnly(await check(forged, rewritten, all), 'H7', { proofs: [rewritten.proof] });
    expectVerified(await check(forged, rewritten, [rewritten.entry]), { proofs: [rewritten.proof] });
  });

  it('shows the entry under the key that is gone as unrecognized', async () => {
    // Neither is the key that signs the record, which stays listed.
    const [first, second] = [newKey('Ed25519'), newKey('Ed25519')];
    const honest = makeCheckpoint(example, 4, AS_OF[3], { key: first });
    const rewritten = makeCheckpoint(forged, 4, AS_OF[3], { key: second });
    const entries = [honest.entry, rewritten.entry];
    const under = (record: ConsentRecord, keys: SigningKey[]) => {
      const jwks = [authorityKey(AUTHORITY), ...keys].map((key) => key.jwk);
      return resolversFor(record, entries, { ...readKeySets(), [AUTHORITY_KEYS]: { keys: jwks } });
    };
    const check = (record: ConsentRecord, proof: HistoryProof, keys: SigningKey[]) => verifyHistory(record, { proofs: [proof] }, under(record, keys));

    expectVerified(await check(example, honest.proof, [first]), { proofs: [honest.proof] });
    expect(rulesOf(await check(forged, rewritten.proof, [first]))).toContain('H6');
    // With both keys listed, the first one stands.
    expectVerified(await check(example, honest.proof, [first, second]), { proofs: [honest.proof] });
    expect(rulesOf(await check(forged, rewritten.proof, [first, second]))).toContain('H7');
    // With the first key gone, its proof fails, and the entry is left as a trace.
    const swapped = await check(example, honest.proof, [second]);
    expect(rulesOf(swapped)).toContain('H6');
    const other = await check(forged, rewritten.proof, [second]);
    expect(other.proofs[0]).toMatchObject({ unrecognizedEntries: 1, conflictingEntries: 0 });
  });
});

describe('attack: an authority with two logs gives each something else', () => {
  const forged = withoutWithdrawal(example);

  it('another version of a checkpoint: nothing shows in one log, and neither version counts in both', async () => {
    const [honest, rewritten] = [makeCheckpoint(example, 4, AS_OF[3]), makeCheckpoint(forged, 4, AS_OF[3])];
    const [first, second] = [honest, rewritten].map((made) => [...log.slice(0, 3), made.entry]) as [LogEntry[], LogEntry[]];
    const check = (record: ConsentRecord, made: Made, entries: LogEntry[]) => verifyHistory(record, { proofs: [made.proof] }, resolversFor(record, entries));

    for (const result of [await check(example, honest, first), await check(forged, rewritten, second)]) {
      expect(verifiedProof(result)).toMatchObject({ number: 4, conflictingEntries: 0, unrecognizedEntries: 0 });
    }
    expectOnly(await check(example, honest, second), 'H7', { proofs: [honest.proof] });
    expectOnly(await check(forged, rewritten, first), 'H7', { proofs: [rewritten.proof] });
  });

  it('a checkpoint that only one log holds: that log shows that the next one is not the first after T', async () => {
    const between = plus(AS_OF[2], 3_600_000);
    const hidden = makeCheckpoint(example, 5, between);
    const [first, second] = [[...log.slice(0, 3), hidden.entry, ...log.slice(3)], log];
    expect(verifiedProof(await verifyExample({ proofs: [checkpoints[3].proof] }, first))).toMatchObject({ previousAsOf: between });
    expect(verifiedProof(await verifyExample({ proofs: [checkpoints[3].proof] }, second))).toMatchObject({ previousAsOf: AS_OF[2] });
    expectOnly(await verifyExample({ proofs: [hidden.proof] }, second), 'H7', { proofs: [hidden.proof] });
  });
});

describe('attack: a stolen key is used on the log', () => {
  // The thief holds the authority's key for a moment. The authority's next checkpoints must count.
  const thiefAt = '2026-10-21T00:00:00Z';
  const stolen = (number: number, asOf: string) => logged(signCheckpoint(newCheckpoint(number, asOf), { signedAt: thiefAt }), thiefAt);

  it.each([
    ['a year ahead', plus(thiefAt, 365 * DAY)],
    ['at the end of time', '9999-12-31T23:59:59.999Z'],
    ['just beyond the skew', plus(thiefAt, LIMITS.logSkewMs + 1)],
  ])('a checkpoint dated %s blocks nothing', async (_, asOf) => {
    const result = await verifyExample({ proofs: [latest.proof] }, [...log.slice(0, 3), stolen(4, asOf), log[3]!]);
    expect(verifiedProof(result)).toMatchObject({ number: 4, previousAsOf: AS_OF[2], conflictingEntries: 1 });
  });

  it('one dated at the edge of the skew blocks no instant beyond the skew', async () => {
    const edge = plus(thiefAt, LIMITS.logSkewMs);
    const theft = stolen(Number.MAX_SAFE_INTEGER, edge);
    // The authority goes on with a number that is free; the checkpoint after the edge counts.
    const blocked = makeCheckpoint(example, 4, edge);
    const next = makeCheckpoint(example, 5, plus(edge, 1));
    const entries = [...log.slice(0, 3), theft, blocked.entry, next.entry];
    const proofs = [blocked.proof, next.proof];
    const result = await verifyExample({ proofs }, entries);
    expectOnly(result, 'H7', { proofs });
    expect(verifiedProof(result)).toMatchObject({ at: '/proofs/1', previousAsOf: edge, conflictingEntries: 1 });
  });

  it('a number that the thief took is lost, and the next free one counts', async () => {
    const theft = stolen(4, thiefAt);
    const taken = makeCheckpoint(example, 4, AS_OF[3]);
    const next = makeCheckpoint(example, 5, '2026-10-24T00:10:00Z');
    const proofs = [taken.proof, next.proof];
    const result = await verifyExample({ proofs }, [...log.slice(0, 3), theft, taken.entry, next.entry]);
    expectOnly(result, 'H7', { proofs });
    expect(result.proofs.map((proof) => proof.at)).toEqual(['/proofs/1']);
  });
});

describe('attack: evidence of one record shown with another', () => {
  const other = readVectorRecord('history/records/another-record.json');

  it('a commitment does not match, although both records hold the same kinds of events', async () => {
    for (const seq of [1, 5, 7]) {
      const commitment = commitmentTo(example, seq);
      expectOnly(await verifyHistory(other, { commitment }, resolversFor(other, log)), 'H1', { commitment });
    }
  });

  it('a proof does not fit, with its own leaf or with the other record\'s', async () => {
    const proofs = [latest.proof, { ...latest.proof, leaf: leafOf(other, 7) }, { ...latest.proof, leaf: { ...latest.proof.leaf, record_uri: other.record_uri } }];
    const result = await verifyHistory(other, { proofs }, resolversFor(other, log));
    expectConsistent(result, { proofs });
    const rulesAt = (i: number) => new Set(result.problems.filter((problem) => problem.at.startsWith(`/proofs/${i}`)).map((problem) => problem.rule));
    expect(rulesAt(0)).toContain('H2');
    expect(rulesAt(1)).toEqual(new Set(['H4']));
    expect(rulesAt(2)).toEqual(new Set(['H2', 'H4']));
  });
});

describe('attack: a signature of one kind passed off as another', () => {
  it('a record attestation does not sign a checkpoint', async () => {
    const { signer, signed_at: signedAt, alg, jwk, kid, value } = example.authority_attestation;
    // The checkpoint takes over the attestation as it stands, time included.
    const signed: SignedCheckpoint = { checkpoint: latest.signed.checkpoint, signature: { signer, signed_at: signedAt, alg, jwk, kid, value } };
    const proofs = [{ ...latest.proof, signed_checkpoint: signed }];
    expectOnly(await verifyExample({ proofs }), 'H6', { proofs });
    expectOnly(await verifyExample({ proofs }, [...log.slice(0, 3), logged(signed)]), 'H6', { proofs: [...proofs] });
  });

  it('a checkpoint signature does not attest a record', async () => {
    // The authority signs a checkpoint at the instant of the response.
    const asOf = example.state.as_of;
    const { signature } = signCheckpoint(newCheckpoint(5, asOf), { signedAt: asOf });
    const record = { ...example, authority_attestation: signature };
    const result = await verifyHistory(record, { proofs: [latest.proof] }, resolversFor(example, log));
    expect(result.record.valid).toBe(false);
    expect(result.record.problems.map((problem) => problem.rule)).toContain('R20');
    expect(result.proofs).toEqual([]);
  });

  it('a checkpoint whose digest is that of the record does not either', async () => {
    // Even a statement over the record's own digest is of another kind and names no record.
    const { disclosures, authority_attestation: attestation, ...attested } = example;
    expect(disclosures).toBeDefined();
    const { signature } = signCheckpoint(newCheckpoint(5, attestation.signed_at), {
      signedAt: attestation.signed_at,
      statement: (right) => ({ ...right, digest: digest(attested) }),
    });
    const result = await verifyRecord({ ...example, authority_attestation: signature }, resolversFor(example));
    expect(result.problems.map((problem) => problem.rule)).toContain('R20');
  });
});

// ---------------------------------------------------------------------------------------
// Limits

async function timed(run: () => Promise<HistoryResult>): Promise<{ result: HistoryResult; ms: number }> {
  const start = performance.now();
  const result = await run();
  return { result, ms: performance.now() - start };
}

describe('limits', () => {
  const evidence = { proofs: [latest.proof] };

  it('checks LIMITS.historyProofs proofs, and lists the first one past them as unchecked', async () => {
    for (const more of [1, 2, 10_000]) {
      const proofs = Array.from({ length: LIMITS.historyProofs + more }, () => latest.proof);
      const { result, ms } = await timed(() => verifyExample({ proofs }));
      expectUnchecked(result, { proofs: proofs.slice(0, LIMITS.historyProofs + 1) });
      expect(result.proofs).toHaveLength(LIMITS.historyProofs);
      expect(result.unchecked.map((entry) => entry.at)).toEqual([`/proofs/${LIMITS.historyProofs}`]);
      expect(ms).toBeLessThan(timeBound(5_000));
    }
  });

  it('reads a proof and a commitment of LIMITS.historyBytes, and none that is longer', async () => {
    const padded = (value: unknown, bytes: number) => JSON.stringify(value).padEnd(bytes, ' ');
    const commitment = commitmentTo(example, 5);
    const fits = { commitment: padded(commitment, LIMITS.historyBytes), proofs: [padded(latest.proof, LIMITS.historyBytes)] };
    expectVerified(await verifyExample(fits), fits);
    const long = { commitment: padded(commitment, LIMITS.historyBytes + 1), proofs: [padded(latest.proof, LIMITS.historyBytes + 1), latest.proof] };
    // A commitment that is too long fails; a proof is left unchecked, for a fresh one can be had.
    const result = await verifyExample(long);
    expect(result.problems.map(({ rule, at }) => [rule, at])).toEqual([['limit', '/commitment']]);
    expect(result.unchecked.map((entry) => entry.at)).toEqual(['/proofs/0']);
    expect(result.proofs.map((proof) => proof.at)).toEqual(['/proofs/1']);
    expect(result.valid).toBe(false);
    const bytes = { proofs: [new TextEncoder().encode(long.proofs[0] as string)] };
    expectUnchecked(await verifyExample(bytes), bytes);
  });

  it('applies the limit of bytes to a proof given as a value', async () => {
    const proofs = [edited(latest.proof, (proof) => Object.assign(proof.signed_checkpoint.signature.jwk, { note: 'x'.repeat(LIMITS.historyBytes) }))];
    expectOnly(await verifyExample({ proofs }), 'H0', { proofs });
  });

  it('reads no deeper than LIMITS.depth', async () => {
    const nested = (depth: number) => {
      let value: unknown = [];
      for (let i = 1; i < depth; i++) value = [value];
      return value;
    };
    for (const form of [(value: unknown) => value, JSON.stringify]) {
      const fits = { proofs: [form(nested(LIMITS.depth))] };
      expectOnly(await verifyExample(fits), 'H0', fits);
      const deep = { proofs: [form(nested(LIMITS.depth + 1))] };
      expectOnly(await verifyExample(deep), 'H0', deep);
    }
  });

  it('survives evidence nested very deep', async () => {
    const open = '['.repeat(30_000);
    const proofs: unknown[] = [`${open}${']'.repeat(30_000)}`, open, JSON.stringify(latest.proof).replace('{', '{"a":'.repeat(10_000))];
    let value: unknown = [];
    for (let i = 0; i < 100_000; i++) value = [value];
    proofs.push(value, { ...latest.proof, leaf: value });
    const given = { commitment: value, proofs };
    const result = await verifyExample(given);
    expectConsistent(result, given);
    expect(result.valid).toBe(false);
    for (const rule of rulesOf(result)) expect(['H0', 'limit']).toContain(rule);
  });

  describe('a log as long as LIMITS.logEntries', () => {
    // One checkpoint a second, which is enough: each costs the same whatever lies between them.
    const start = Date.parse('2026-10-24T00:00:00Z');
    const at = (i: number) => new Date(start + i * 1000).toISOString();
    const costly = newKey('ES384');
    let entries: LogEntry[];
    let last: Made;

    beforeAll(() => {
      entries = Array.from({ length: LIMITS.logEntries - 1 }, (_, i) => logged(signCheckpoint(newCheckpoint(i + 1, at(i))), at(i)));
      last = makeCheckpoint(example, LIMITS.logEntries, at(LIMITS.logEntries - 1));
      entries.push(logged(last.signed, at(LIMITS.logEntries - 1)));
    }, 60_000);

    it('is read in reasonable time, with as many proofs as are checked', async () => {
      const proofs = Array.from({ length: LIMITS.historyProofs }, () => last.proof);
      const { result, ms } = await timed(() => verifyExample({ proofs }, entries));
      expectVerified(result, { proofs });
      expect(result.proofs[0]).toMatchObject({ number: LIMITS.logEntries, previousAsOf: at(LIMITS.logEntries - 2), conflictingEntries: 0 });
      expect(ms, `the check took ${Math.round(ms)} ms`).toBeLessThan(timeBound(15_000));
    }, 120_000);

    it('leaves the proof unchecked when the log has one entry more', async () => {
      const more = [...entries, logged(signCheckpoint(newCheckpoint(LIMITS.logEntries + 1, at(LIMITS.logEntries))), at(LIMITS.logEntries))];
      const { result, ms } = await timed(() => verifyExample({ proofs: [last.proof] }, more));
      expectUnchecked(result, { proofs: [last.proof] });
      expect(ms).toBeLessThan(timeBound(5_000));
    }, 120_000);

    it.each<[string, () => string]>([
      // Nothing is wrong with it but the signature, and that shows last.
      [
        'the longest signed checkpoints there can be',
        () => {
          const key = { ...newKey('ML-DSA-65'), kid: authorityKey(AUTHORITY).kid };
          return jcs(signCheckpoint(last.signed.checkpoint, { key, header: headerOf(key, 2833) }));
        },
      ],
      // Signed with a listed key, so that the signature is checked, over another statement.
      ['the costliest signatures', () => jcs(signCheckpoint(last.signed.checkpoint, { key: costly, statement: (right) => ({ ...right, signer: STRANGER }) }))],
      ['JSON as long as an entry may be', () => `[${'0,'.repeat(LIMITS.logEntryBytes / 2 - 1)}0]`],
      ['text far past the limit', () => `[${'0,'.repeat(2_000_000)}0]`],
    ])('is read in reasonable time when a stranger has filled it with %s', async (_, make) => {
      const text = make();
      const filled = [...Array.from({ length: LIMITS.logEntries - 1 }, (): LogEntry => ({ entry: text, loggedAt: at(0) })), entries.at(-1)!];
      const sets = { ...readKeySets(), [AUTHORITY_KEYS]: { keys: [authorityKey(AUTHORITY).jwk, costly.jwk] } };
      const resolvers: HistoryResolvers = { ...resolversFor(example, [], sets), checkpoints: listing(filled) };
      const { result, ms } = await timed(() => verifyHistory(example, { proofs: [last.proof] }, resolvers));
      expectVerified(result, { proofs: [last.proof] });
      expect(verifiedProof(result)).toMatchObject({ conflictingEntries: 0, unrecognizedEntries: LIMITS.logEntries - 1 });
      expect(ms, `the check took ${Math.round(ms)} ms`).toBeLessThan(timeBound(30_000));
    }, 180_000);
  });

  it('counts the entries of all authorities together', LOG_TIMEOUT, async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const successor = makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR });
    // Entries that are cheap to reject, so that only their number matters.
    const filler = (count: number, loggedAt: string): LogEntry[] => Array.from({ length: count }, () => ({ entry: '', loggedAt }));
    const proofs = [latest.proof, successor.proof];
    const half = LIMITS.logEntries / 2;
    const verifyWith = (count: number) =>
      verifyHistory(
        record,
        { proofs },
        {
          ...resolversFor(record),
          checkpoints: async (id) =>
            id === AUTHORITY ? [...filler(half - 1, AS_OF[0]), latest.entry] : [...filler(count - 1, successor.entry.loggedAt), successor.entry],
        },
      );
    expectVerified(await verifyWith(half), { proofs });
    const result = await verifyWith(half + 1);
    expectUnchecked(result, { proofs });
    expect(result.proofs.length).toBeLessThan(2);
  });

  it('reports at most LIMITS.historyProblems for a proof, and something for each that fails', async () => {
    const wrong = edited(latest.proof, (proof) => {
      proof.leaf.digest = base64url(randomBytes(32));
      proof.signed_checkpoint.signature.signed_at = '2026-10-23T00:00:00Z';
      proof.path.reverse();
    });
    const proofs = Array.from({ length: LIMITS.historyProofs }, () => wrong);
    const result = await verifyExample({ proofs }, []);
    expect(new Set(result.problems.map((p) => p.at.split('/')[2])).size).toBe(LIMITS.historyProofs);
    expect(result.valid).toBe(false);
    expect(result.proofs).toEqual([]);

    // The first has far more wrong with it than is reported; the second shows all the same.
    const noisy = edited(latest.proof, (proof) => proof.path.splice(0, proof.path.length, ...Array.from({ length: 256 }, () => otherPadBits(base64url(randomBytes(32))))));
    const two = await verifyExample({ proofs: [noisy, wrong] });
    expect(two.problems.filter((p) => p.at.startsWith('/proofs/0'))).toHaveLength(LIMITS.historyProblems);
    expect(two.problems.some((p) => p.at.startsWith('/proofs/1'))).toBe(true);
  });

  it('takes the number of log entries to read from the caller', async () => {
    const full = resolversFor(example, log);
    for (const maxLogEntries of [log.length, log.length + 1, LIMITS.logEntries * 2]) {
      expectVerified(await verifyHistory(example, evidence, { ...full, maxLogEntries }), evidence);
    }
    for (const maxLogEntries of [0, 1, log.length - 1]) {
      expectUnchecked(await verifyHistory(example, evidence, { ...full, maxLogEntries }), evidence);
    }
    // What is no count leaves the documented limit in force; it lifts nothing.
    const tooMany = [...Array.from({ length: LIMITS.logEntries }, (): LogEntry => ({ entry: '', loggedAt: AS_OF[0] })), ...log.slice(-1)];
    for (const maxLogEntries of [-1, 1.5, Number.NaN, Number.NEGATIVE_INFINITY, '9999999' as unknown as number]) {
      expectVerified(await verifyHistory(example, evidence, { ...full, maxLogEntries }), evidence);
      expectUnchecked(await verifyHistory(example, evidence, { ...full, checkpoints: listing(tooMany), maxLogEntries }), evidence);
    }
    for (const maxLogEntries of [tooMany.length, Number.POSITIVE_INFINITY]) {
      expectVerified(await verifyHistory(example, evidence, { ...full, checkpoints: listing(tooMany), maxLogEntries }), evidence);
    }
  });

  it('lets other work run while it reads a long log', async () => {
    const filled = [...Array.from({ length: 2_000 }, (): LogEntry => ({ entry: '{}', loggedAt: AS_OF[0] })), log.at(-1)!];
    let turns = 0;
    let done = false;
    const tick = (): void => {
      turns += 1;
      if (!done) setImmediate(tick);
    };
    setImmediate(tick);
    const result = await verifyHistory(example, evidence, { ...resolversFor(example), checkpoints: listing(filled) });
    done = true;
    expectVerified(result, evidence);
    expect(turns).toBeGreaterThan(20);
  });

  describe('what the caller changes while the promise is pending', () => {
    const forged = withoutWithdrawal(example);
    const rewritten = makeCheckpoint(forged, 4, AS_OF[3]);
    const junk = Array.from({ length: 200 }, (): LogEntry => ({ entry: '{}', loggedAt: log[2]!.loggedAt }));

    it('the list of entries: it is read as it was when the resolver gave it', async () => {
      const held = [...log.slice(0, 3), ...junk, log[3]!];
      const checkpoints = async () => {
        setImmediate(() => held.splice(0, held.length));
        return held;
      };
      expectVerified(await verifyHistory(example, evidence, { ...resolversFor(example), checkpoints }), evidence);
      expect(held).toHaveLength(0);
    });

    it('the entries and their bytes: a resolver may use its buffer again', async () => {
      const honest = Buffer.from(log[3]!.entry as string, 'utf8');
      const other = Buffer.from(rewritten.entry.entry as string, 'utf8');
      const buffer = Buffer.alloc(Math.max(honest.length, other.length), ' ');
      const proofs = [rewritten.proof];
      for (const turns of [1, 2, 3]) {
        honest.copy(buffer);
        const entry = { entry: buffer.subarray(0, honest.length) as Uint8Array, loggedAt: log[3]!.loggedAt };
        const overwrite = (left: number): void => {
          if (left > 0) return void setImmediate(() => overwrite(left - 1));
          other.copy(buffer);
          entry.entry = buffer.subarray(0, other.length);
          entry.loggedAt = '2031-01-01T00:00:00Z';
        };
        const checkpoints = async () => {
          overwrite(turns);
          return [...log.slice(0, 3), ...junk, entry];
        };
        expectOnly(await verifyHistory(forged, { proofs }, { ...resolversFor(forged), checkpoints }), 'H7', { proofs });
      }
    });

    it('the evidence and the record: they are read before the first resolver is called', async () => {
      const record = structuredClone(example);
      const asValue = structuredClone(latest.proof);
      const asBytes = new TextEncoder().encode(JSON.stringify(latest.proof));
      const proofs: unknown[] = [asValue, asBytes];
      const given = { commitment: commitmentTo(example, 5) as unknown, proofs };
      const full = resolversFor(record, log);
      const result = await verifyHistory(record, given, {
        ...full,
        keySet: async (uri) => {
          given.commitment = undefined;
          (asValue.leaf as { seq: number }).seq = 1;
          (asValue.signed_checkpoint.checkpoint as { number: number }).number = 99;
          asBytes.fill(0x20);
          proofs.length = 0;
          record.state.events.length = 1;
          return full.keySet!(uri);
        },
      });
      expectVerified(result, { commitment: commitmentTo(example, 5), proofs: [latest.proof, latest.proof] });
      for (const proof of result.proofs) expect(proof).toMatchObject({ number: 4, seq: latest.proof.leaf.seq, asOf: AS_OF[3] });
    });
  });

  it.each<[string, (record: { state: Record<string, unknown> & { events: Record<string, unknown>[] } }, shared: unknown) => void]>([
    ['its last event', ({ state }, shared) => (state.events.at(-1)!['note'] = shared)],
    ['the time of an event', ({ state }, shared) => (state.events[1]!['recorded_at'] = shared)],
    ['the digest in an event', ({ state }, shared) => (state.events[1]!['prev_digest'] = shared)],
    ['as_of', ({ state }, shared) => (state['as_of'] = shared)],
    ['record_uri', (record, shared) => Object.assign(record, { record_uri: shared })],
  ])('is not slowed down by a record that holds one object in very many places, in %s', async (_, put) => {
    // Small in memory, and 2^40 times as long as text: a parser that keeps YAML aliases gives such values.
    let shared: unknown = 'x';
    for (let i = 0; i < 40; i++) shared = [shared, shared];
    const record = structuredClone(example) as unknown as Parameters<typeof put>[0];
    put(record, shared);
    const { result, ms } = await timed(() => verifyHistory(record, evidence, resolversFor(example, log)));
    expect(result.record.valid).toBe(false);
    expect(result.record).toEqual(await verifyRecord(record, resolversFor(example, log)));
    expect([result.valid, result.problems, result.proofs]).toEqual([false, [], []]);
    expect(ms, `the check took ${Math.round(ms)} ms`).toBeLessThan(timeBound(3_000));
  });

  it('reports H0 for a value that is no JSON value somewhere', async () => {
    class Checkpoint {}
    for (const change of [
      (proof: HistoryProof) => Object.assign(proof, { note: undefined }),
      (proof: HistoryProof) => Object.assign(proof.leaf, { salt: undefined }),
      (proof: HistoryProof) => Object.assign(proof.signed_checkpoint, { checkpoint: Object.assign(new Checkpoint(), latest.signed.checkpoint) }),
      (proof: HistoryProof) => Object.assign(proof.leaf, { seq: 5n }),
      (proof: HistoryProof) => Object.assign(proof.leaf, { toJSON: () => latest.proof.leaf }),
    ]) {
      const proofs = [edited(latest.proof, (proof) => void change(proof))];
      expectOnly(await verifyExample({ proofs }), 'H0', { proofs });
    }
  });

  it('is not slowed down by a proof that fails for every reason', async () => {
    const { result, ms } = await timed(() => verifyExample(evidence, []));
    expectOnly(result, 'H7', evidence);
    expect(ms).toBeLessThan(timeBound(2_000));
  });
});

describe('history-proof.schema.json', () => {
  interface Schema {
    readonly $id: string;
    readonly $defs: Readonly<Record<string, Record<string, unknown>>>;
  }
  const read = (file: string) => JSON.parse(readFileSync(new URL(`spec/${file}`, REPO_ROOT_URL), 'utf8')) as Schema;
  const history = read('history-proof.schema.json');
  const record = read('consent-authority-record.schema.json');
  const properties = (schema: unknown) => (schema as { properties: Record<string, Record<string, unknown>> }).properties;

  it('copies its shared definitions from the record schema without a change', () => {
    const shared = Object.keys(history.$defs).filter((name) => Object.hasOwn(record.$defs, name));
    expect(shared.sort()).toEqual(['dateTime', 'httpsUri', 'sha256Base64url']);
    for (const name of shared) expect(history.$defs[name], name).toEqual(record.$defs[name]);

    // The signature of a checkpoint is the profile's, with a jwk of its own, a bound on `value`,
    // and neither a key binding nor a time-stamp token.
    const own = properties(history.$defs['checkpointSignature']);
    const signature = properties(record.$defs['signature']);
    for (const name of ['signed_at', 'alg', 'kid']) expect(own[name], name).toEqual(signature[name]);
    expect(own['value']).toEqual({ ...signature['value'], maxLength: 8192 });
    expect(Object.keys(own).sort()).toEqual(['alg', 'jwk', 'kid', 'signed_at', 'signer', 'value']);
  });

  it('lets a jwk hold the members that its thumbprint covers, and no others', async () => {
    const forms = history.$defs['checkpointJwk']!['oneOf'] as Record<string, unknown>[];
    for (const form of forms) {
      expect(form['additionalProperties']).toBe(false);
      expect(Object.keys(properties(form)).sort()).toEqual([...(form['required'] as string[])].sort());
    }
    const members = (alg: (typeof ALGORITHMS)[number]) => Object.keys(newKey(alg).jwk).sort().join();
    const allowed = new Set(forms.map((form) => [...(form['required'] as string[])].sort().join()));
    expect(new Set(ALGORITHMS.map(members))).toEqual(allowed);
  });

  describe('bounds every signed checkpoint below LIMITS.logEntryBytes', () => {
    // The `uri` format of the profile: the characters of RFC 3986 only, which JSON writes as they are.
    const uri = /^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$/;
    const strict = new Ajv2020({ strict: false, formats: { uri, 'date-time': true } }).compile({
      $id: `${history.$id}?signed-checkpoint`,
      $ref: '#/$defs/signedCheckpoint',
      $defs: history.$defs,
    });

    const key = (length: number) => 'A'.repeat(length);
    const largestKeys: [string, Record<string, string>][] = [
      ['Ed25519', { kty: 'OKP', crv: 'Ed25519', x: key(43) }],
      ['ES256', { kty: 'EC', crv: 'P-256', x: key(43), y: key(43) }],
      ['ES384', { kty: 'EC', crv: 'P-384', x: key(64), y: key(64) }],
      ['PS256', { kty: 'RSA', n: key(683), e: key(6) }],
      ['ML-DSA-65', { kty: 'AKP', alg: 'ML-DSA-65', pub: key(2603) }],
    ];

    const largest = (jwk: Record<string, string>, longUri = 'https://a/'.padEnd(2048, 'x')) => ({
      checkpoint: { profile: HISTORY_PROFILE, authority_id: longUri, number: Number.MAX_SAFE_INTEGER, as_of: '2026-10-24T00:00:00.000Z', root: key(43) },
      // The schema does not tie `alg` to the jwk, so the longest name goes with each.
      signature: { signer: longUri, signed_at: '2026-10-24T00:00:00.000Z', alg: 'ML-DSA-65', jwk, kid: key(43), value: `${key(4000)}..${key(4190)}` },
    });

    it.each(largestKeys)('%s: the largest that the schema admits', (_, jwk) => {
      const signed = largest(jwk);
      expect(strict(signed), JSON.stringify(strict.errors)).toBe(true);
      // It is the largest: no string of it can be longer, nor the number, and it has no optional member.
      const grow = (value: unknown, path: readonly string[]): void => {
        if (typeof value === 'object' && value !== null) {
          for (const [name, child] of Object.entries(value)) grow(child, [...path, name]);
          return;
        }
        const copy = structuredClone(signed) as Record<string, unknown>;
        const parent = path.slice(0, -1).reduce<Record<string, unknown>>((node, name) => node[name] as Record<string, unknown>, copy);
        parent[path.at(-1)!] = typeof value === 'number' ? value + 1 : `${String(value)}${/(as_of|signed_at)$/.test(path.at(-1)!) ? '0' : 'A'}`;
        expect(strict(copy), path.join('/')).toBe(false);
      };
      grow(signed, []);
      const octets = Buffer.byteLength(jcs(signed));
      expect(octets).toBeGreaterThan(12_000);
      expect(octets).toBeLessThan(LIMITS.logEntryBytes);
    });

    const longId = `${AUTHORITY}/`.padEnd(2048, 'x');
    const longRecord = withAuthorityId(longId);
    it.each([...ALGORITHMS])('%s: the largest genuine one counts', LOG_TIMEOUT, async (alg) => {
      // 4096 bits and the longest exponent below 2^31.
      const signer = newKey(alg, { modulusLength: 4096, publicExponent: 0x7fffffff });
      const signatureLength = { Ed25519: 86, ES256: 86, ES384: 128, PS256: 683, 'ML-DSA-65': 4412 }[alg];
      const made = makeCheckpoint(longRecord, Number.MAX_SAFE_INTEGER, '2026-10-24T00:00:00.001Z', {
        authorityId: longId,
        key: signer,
        signedAt: '2026-10-24T00:00:10.001Z',
        header: headerOf(signer, Math.floor(((8192 - 2 - signatureLength) * 3) / 4)),
      });
      expect(made.signed.signature.value.length).toBeGreaterThan(8188);
      expect(made.signed.signature.value.length).toBeLessThanOrEqual(8192);
      const sets = readKeySets();
      const resolvers = resolversFor(longRecord, [made.entry], { ...sets, [AUTHORITY_KEYS]: { keys: [authorityKey(longId).jwk, signer.jwk] } });
      const result = await verifyHistory(longRecord, { proofs: [made.proof] }, resolvers);
      expectVerified(result, { proofs: [made.proof] });
      expect(verifiedProof(result)).toMatchObject({ alg, number: Number.MAX_SAFE_INTEGER });
      expect((made.entry.entry as string).length).toBeLessThan(LIMITS.logEntryBytes);
    });
  });
});
