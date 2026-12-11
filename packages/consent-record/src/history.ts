/**
 * The history extension (spec/history.md, rules H0–H7): a commitment to a record's history
 * that an asset carries, and proofs that the authority had committed to that history in a
 * checkpoint which a log holds. A check that lacks its key set or log is reported in
 * `unchecked`, never passed silently.
 */
import { createHash } from 'node:crypto';
import { keySetsByAuthority } from './check';
import { digestOf, fromBase64url, instant, isInstant } from './encoding';
import { isLongerThan, parseText, valueProblems } from './ijson';
import { canonicalize } from './jcs';
import { verifySignature, type CheckpointStatement, type SignatureFields } from './jws';
import { clip, LIMITS } from './limits';
import type { ConsentRecord } from './record';
import { historySchemaProblems, type HistoryDocument } from './schema';
import type {
  HistoryEvidence,
  HistoryProblem,
  HistoryResolvers,
  HistoryResult,
  HistoryRuleId,
  HistoryUnchecked,
  JwkSet,
  Problem,
  VerifiedCommitment,
  VerifiedHistoryProof,
  VerifyResult,
} from './types';
import { listedKeys, reasonOf, verifyRecord } from './verify';

interface RecordCommitment {
  readonly seq: number;
  readonly digest: string;
}

interface Leaf {
  readonly record_uri: string;
  readonly seq: number;
  readonly digest: string;
  readonly salt: string;
}

interface SignedCheckpoint {
  readonly checkpoint: {
    readonly profile: string;
    readonly authority_id: string;
    readonly number: number;
    readonly as_of: string;
    readonly root: string;
  };
  readonly signature: SignatureFields & { readonly signer: string; readonly signed_at: string };
}

interface HistoryProof {
  readonly leaf: Leaf;
  readonly path: readonly string[];
  readonly signed_checkpoint: SignedCheckpoint;
}

/** What one piece of evidence came to: problems, or why it was not checked, or what it shows. */
interface Outcome<T> {
  readonly problems?: readonly HistoryProblem[];
  readonly unchecked?: string;
  readonly verified?: T;
}

export async function verifyHistory(input: unknown, evidence: HistoryEvidence, given: HistoryResolvers = {}): Promise<HistoryResult> {
  const resolvers = askingOnce(given);
  // Whatever is needed of the record and the evidence is taken before anything is awaited, so
  // that the caller may change them meanwhile, and so that the evidence is checked against the
  // very record that `verifyRecord` checked.
  const value = parsed(input);
  const history = historyOf(value?.value);
  const documents = readEvidence(evidence);
  const record = await verifyRecord(value === undefined ? input : value.value, resolvers);
  if (documents === undefined) {
    const message = 'the evidence is not a plain object with no members but `commitment` and `proofs` (an array)';
    return result(record, [{ rule: 'internal', at: '', message }], [], undefined, []);
  }
  if (!record.valid) {
    const reason = 'the record does not verify';
    const places = [...(documents.commitment === undefined ? [] : ['/commitment']), ...documents.proofs.map((_, i) => `/proofs/${i}`)];
    return result(record, [], places.map((at) => ({ at, reason })), undefined, []);
  }

  // Only for a record given as a value that reads differently each time, such as a Proxy.
  if (!(history instanceof History)) return result(record, [failure('', history.error)], [], undefined, []);
  const problems: HistoryProblem[] = [];
  const unchecked: HistoryUnchecked[] = [];
  const collect = <T>(at: string, outcome: Outcome<T>): T | undefined => {
    problems.push(...(outcome.problems ?? []).slice(0, LIMITS.historyProblems));
    if (outcome.unchecked !== undefined) unchecked.push({ at, reason: clip(outcome.unchecked) });
    return outcome.verified;
  };

  let commitment: VerifiedCommitment | undefined;
  if (documents.commitment !== undefined) {
    const read = documents.commitment;
    commitment = collect('/commitment', 'value' in read ? await guarded('/commitment', () => checkCommitment(read.value, history)) : read);
  }
  const proofs: VerifiedHistoryProof[] = [];
  const outside = new Outside(resolvers);
  for (const [i, read] of documents.proofs.entries()) {
    const at = `/proofs/${i}`;
    if (i === LIMITS.historyProofs) {
      unchecked.push({ at, reason: `more than ${LIMITS.historyProofs} history proofs were given; this one and any after it are not checked` });
      break;
    }
    const verified = collect(at, 'value' in read ? await guarded(at, () => checkProof(at, read.value, history, outside)) : read);
    if (verified !== undefined) proofs.push(verified);
  }
  return result(record, problems, unchecked, commitment, proofs);
}

/**
 * The caller's resolvers, with each key set fetched once: the record's signatures and its
 * checkpoints are then checked against the same answer. Members are read here, so that a
 * resolver object may be a class instance.
 */
function askingOnce(given: HistoryResolvers): HistoryResolvers {
  try {
    const { keySet, did, timestampTrust, checkpoints, maxLogEntries } = given;
    const sets = new Map<string, Promise<JwkSet | undefined>>();
    const keySetOnce = (uri: string): Promise<JwkSet | undefined> => {
      let pending = sets.get(uri);
      if (!pending) {
        pending = (async () => keySet!.call(given, uri))();
        sets.set(uri, pending);
      }
      return pending;
    };
    return {
      ...(keySet === undefined ? {} : { keySet: keySetOnce }),
      ...(did === undefined ? {} : { did: (url: string) => did.call(given, url) }),
      ...(timestampTrust === undefined ? {} : { timestampTrust }),
      ...(checkpoints === undefined ? {} : { checkpoints: (authorityId: string) => checkpoints.call(given, authorityId) }),
      ...(maxLogEntries === undefined ? {} : { maxLogEntries }),
    };
  } catch {
    return {};
  }
}

function result(
  record: VerifyResult,
  problems: readonly HistoryProblem[],
  unchecked: readonly HistoryUnchecked[],
  commitment: VerifiedCommitment | undefined,
  proofs: readonly VerifiedHistoryProof[],
): HistoryResult {
  const valid = record.valid && problems.length === 0;
  const complete = valid && record.complete && unchecked.length === 0;
  return { record, valid, complete, problems, unchecked, ...(commitment === undefined ? {} : { commitment }), proofs };
}

/**
 * The record as a value: parsed when it is text, `undefined` when the text holds no object. A
 * JSON string that itself holds the text of a record is no record, and `verifyRecord` would
 * read it as one.
 */
function parsed(input: unknown): { readonly value: unknown } | undefined {
  if (typeof input !== 'string' && !(input instanceof Uint8Array)) return { value: input };
  try {
    const text = parseText(input);
    return text.ok && typeof text.value === 'object' ? { value: text.value } : undefined;
  } catch {
    return undefined;
  }
}

/** The history of what may be a record; an error when it is none, which `verifyRecord` then says. */
function historyOf(record: unknown): History | { readonly error: unknown } {
  try {
    return new History(record as ConsentRecord);
  } catch (error) {
    return { error };
  }
}

interface Documents {
  readonly commitment: Read<RecordCommitment> | undefined;
  readonly proofs: readonly Read<HistoryProof>[];
}

/**
 * The evidence, read and copied, with one proof more than are checked so that the excess
 * shows. `undefined` when it is not a plain object with these members only: a proof given in
 * its place, or under a misspelt name, must not pass for no evidence.
 */
function readEvidence(evidence: HistoryEvidence): Documents | undefined {
  try {
    const proto: unknown = Object.getPrototypeOf(evidence);
    if (typeof evidence !== 'object' || (proto !== Object.prototype && proto !== null)) return undefined;
    if (Reflect.ownKeys(evidence).some((name) => name !== 'commitment' && name !== 'proofs')) return undefined;
    const { commitment, proofs = [] } = evidence;
    if (!Array.isArray(proofs)) return undefined;
    return {
      commitment: commitment === undefined ? undefined : readGiven('recordCommitment', commitment, '/commitment'),
      proofs: Array.from(proofs.slice(0, LIMITS.historyProofs + 1) as unknown[], (proof, i) => readGiven('historyProof', proof, `/proofs/${i}`)),
    };
  } catch {
    return undefined;
  }
}

function failure(at: string, error: unknown): HistoryProblem {
  return { rule: 'internal', at, message: clip(`verifier failure: ${reasonOf(error)}`) };
}

async function guarded<T>(at: string, check: () => Outcome<T> | Promise<Outcome<T>>): Promise<Outcome<T>> {
  try {
    return await check();
  } catch (error) {
    return { problems: [failure(at, error)] };
  }
}

/** The events of a valid record: numbered from 1, chained by digest, `recorded_at` never decreasing (R8). */
class History {
  readonly recordUri: string;
  readonly asOf: number;
  readonly length: number;
  /** The key set of each authority that serves the record or handed it over. */
  readonly keySets: ReadonlyMap<string, string>;
  /** The digest of each event, which the next event carries as `prev_digest` (R8). */
  private readonly digests: readonly string[];
  private readonly recorded: readonly string[];
  private readonly times: readonly number[];
  /** The hand-overs, in order: the `seq` of each and the authority it hands the record to. */
  private readonly handOvers: readonly { readonly seq: number; readonly to: string }[];
  private readonly firstAuthority: string;

  constructor(record: ConsentRecord) {
    // Nothing has judged the record yet. A value may hold one object in many places, and so be
    // far longer as text than in memory. `verifyRecord` refuses such a record by the same walk.
    if (valueProblems(record).length > 0) throw new TypeError('the record is no I-JSON value within the limits');
    const events = record.state.events;
    this.recordUri = record.record_uri;
    this.asOf = instant(record.state.as_of);
    this.length = events.length;
    this.keySets = keySetsByAuthority(record as unknown as Record<string, unknown>);
    this.digests = [...events.slice(1).map((e) => e.prev_digest as string), digestOf(events.at(-1))];
    this.recorded = events.map((e) => e.recorded_at);
    this.times = this.recorded.map(instant);
    this.handOvers = events.flatMap((e) => (e.type === 'authority_transferred' ? [{ seq: e.seq, to: e.to_authority }] : []));
    this.firstAuthority = record.agreements[0]!.agreement.authority_id;
  }

  digest(seq: number): string | undefined {
    return this.digests[seq - 1];
  }

  recordedAt(seq: number): string | undefined {
    return this.recorded[seq - 1];
  }

  /** The `seq` of the last event recorded at or before `t`; 0 when there is none. */
  headAt(t: number): number {
    let seq = this.length;
    while (seq > 0 && this.times[seq - 1]! > t) seq--;
    return seq;
  }

  /** R10: the authority in charge once the events up to `seq` are recorded. */
  authorityAfter(seq: number): string {
    return this.handOvers.findLast((h) => h.seq <= seq)?.to ?? this.firstAuthority;
  }
}

/** H0 on the encoding, and H1. */
function checkCommitment({ seq, digest }: RecordCommitment, history: History): Outcome<VerifiedCommitment> {
  const at = '/commitment';
  const encoding = encodingProblems(at, { digest });
  if (encoding.length > 0) return { problems: encoding };
  const recordedAt = history.recordedAt(seq);
  if (recordedAt === undefined) {
    const message = `the record has no event ${seq}, only ${history.length}: the response is older than the commitment, or events are missing`;
    return { problems: [{ rule: 'H1', at: `${at}/seq`, message }] };
  }
  if (history.digest(seq) !== digest) {
    const message = `event ${seq} of the record has another digest: the commitment was made for another history`;
    return { problems: [{ rule: 'H1', at: `${at}/digest`, message }] };
  }
  const nextRecordedAt = history.recordedAt(seq + 1);
  return { verified: { seq, recordedAt, ...(nextRecordedAt === undefined ? {} : { nextRecordedAt }) } };
}

/** H0 on the encodings, and H2–H7. The key set and the log are asked for only when nothing else is wrong. */
async function checkProof(at: string, proof: HistoryProof, history: History, outside: Outside): Promise<Outcome<VerifiedHistoryProof>> {
  const { leaf, path, signed_checkpoint: signed } = proof;
  const { checkpoint, signature } = signed;
  const encoding = [
    ...encodingProblems(`${at}/leaf`, { digest: leaf.digest, salt: leaf.salt }),
    ...encodingProblems(`${at}/path`, path),
    ...checkpointEncodingProblems(`${at}/signed_checkpoint`, signed),
  ];
  if (encoding.length > 0) return { problems: encoding };

  const asOf = instant(checkpoint.as_of);
  // A leaf for another record is wrong whatever a later response holds: `record_uri` never changes.
  if (leaf.record_uri === history.recordUri && leaf.seq > history.length && asOf >= history.asOf) {
    return { unchecked: 'the record response is older than the checkpoint: resolve the record again' };
  }

  const problems: HistoryProblem[] = [];
  const problem = (rule: HistoryRuleId, place: string, message: string): void => {
    problems.push({ rule, at: `${at}${place}`, message: clip(message) });
  };

  if (leaf.record_uri !== history.recordUri) problem('H2', '/leaf/record_uri', 'the leaf is for another record');
  if (history.recordedAt(leaf.seq) === undefined) {
    problem('H2', '/leaf/seq', `the record has no event ${leaf.seq}, only ${history.length}`);
  } else if (history.digest(leaf.seq) !== leaf.digest) {
    problem('H2', '/leaf/digest', `event ${leaf.seq} of the record has another digest: the checkpoint was made for another history`);
  }

  const head = history.headAt(asOf);
  if (leaf.seq < head) {
    const message = `event ${leaf.seq + 1} claims to be recorded by the checkpoint's as_of, but the checkpoint ends at event ${leaf.seq}`;
    problem('H3', '/leaf/seq', message);
  } else if (leaf.seq > head && leaf.seq <= history.length) {
    problem('H3', '/leaf/seq', `event ${leaf.seq} was recorded after the checkpoint's as_of`);
  }

  if (rootFrom(leaf, path) !== checkpoint.root) problem('H4', '/path', 'the path does not lead from the leaf to the root');

  const authority = history.authorityAfter(head);
  if (checkpoint.authority_id !== authority) {
    problem('H5', '/signed_checkpoint/checkpoint/authority_id', `the authority in charge at as_of was ${authority}`);
  }
  if (signature.signer !== checkpoint.authority_id) {
    problem('H5', '/signed_checkpoint/signature/signer', "the signer is not the checkpoint's authority");
  }
  const digest = digestOf(checkpoint);
  for (const message of signatureProblems(signed, digest)) problem('H6', '/signed_checkpoint/signature', message);
  if (instant(signature.signed_at) < asOf) problem('H6', '/signed_checkpoint/signature/signed_at', 'signed_at is before as_of');
  if (problems.length > 0) return { problems };

  const keys = await outside.keys(history.keySets.get(authority));
  if ('reason' in keys) return { unchecked: keys.reason };
  if (!keys.value.has(signature.kid)) {
    problem('H6', '/signed_checkpoint/signature/kid', `key ${signature.kid} is not in the key set of ${authority}`);
    return { problems };
  }
  const log = await outside.log(authority, keys.value);
  if ('reason' in log) return { unchecked: log.reason };
  const { counted, refused, conflicting, unrecognized } = log.value;
  const entry = counted.get(digest);
  if (entry === undefined) {
    const why = refused.get(digest);
    const others = `${conflicting} conflicting and ${unrecognized} unrecognized entries`;
    const message = why === undefined ? `the log does not hold this checkpoint (it has ${others})` : `the log's entry for this checkpoint does not count: ${why}`;
    problem('H7', '/signed_checkpoint', message);
    return { problems };
  }
  return {
    verified: {
      at,
      authorityId: authority,
      number: checkpoint.number,
      asOf: checkpoint.as_of,
      ...(entry.previousAsOf === undefined ? {} : { previousAsOf: entry.previousAsOf }),
      loggedAt: entry.loggedAt,
      seq: leaf.seq,
      laterEvents: history.length - leaf.seq,
      alg: entry.alg,
      quantumResistant: entry.alg === 'ML-DSA-65',
      conflictingEntries: conflicting,
      unrecognizedEntries: unrecognized,
    },
  };
}

/** Why the signature over the checkpoint's statement does not verify; the key set is another check. */
function signatureProblems({ checkpoint, signature }: SignedCheckpoint, digest: string): string[] {
  const statement: CheckpointStatement = {
    profile: checkpoint.profile,
    authority_id: checkpoint.authority_id,
    statement: 'history_checkpoint',
    digest,
    signer: signature.signer,
    signed_at: signature.signed_at,
  };
  return verifySignature(signature, statement);
}

const LEAF = Uint8Array.of(0x00);
const NODE = Uint8Array.of(0x01);

/** The root that a leaf and its path give (spec/history.md, "The tree"), base64url. */
function rootFrom(leaf: Leaf, path: readonly string[]): string {
  const index = createHash('sha256').update(leaf.record_uri, 'utf8').digest();
  let hash = createHash('sha256').update(LEAF).update(canonicalize(leaf), 'utf8').digest();
  path.forEach((item, i) => {
    const depth = path.length - 1 - i;
    const isRight = ((index[depth >> 3]! >> (7 - (depth & 7))) & 1) === 1;
    const sibling = fromBase64url(item);
    const [left, right] = isRight ? [sibling, hash] : [hash, sibling];
    hash = createHash('sha256').update(NODE).update(left).update(right).digest();
  });
  return hash.toString('base64url');
}

/** A document that was read, or why it was not. */
type Read<T> = { readonly value: T } | Outcome<never>;

/**
 * A commitment or a proof as the caller gave it. One that is too long fails as a commitment,
 * which nobody has cause to pad; a proof stays unchecked, for the next one may be shorter.
 */
function readGiven<T>(kind: HistoryDocument, given: unknown, at: string): Read<T> {
  try {
    if (isText(given) && isLongerThan(given, LIMITS.historyBytes)) {
      const message = `the text is longer than ${LIMITS.historyBytes} bytes`;
      return kind === 'recordCommitment' ? { problems: [{ rule: 'limit', at, message }] } : { unchecked: message };
    }
    return readDocument<T>(kind, given, at);
  } catch (error) {
    return { problems: [failure(at, error)] };
  }
}

function isText(given: unknown): given is string | Uint8Array {
  return typeof given === 'string' || given instanceof Uint8Array;
}

/**
 * H0: a document of the evidence as I-JSON that fits the schema, as a copy of its own. `at` is
 * its place in the evidence. The caller has looked at the length of a text; a value that is too
 * long or too deep for the limits does not fit the schema either.
 */
function readDocument<T>(kind: HistoryDocument, given: unknown, at: string): Read<T> {
  const refused = (problems: readonly Problem[]): Read<T> => ({
    problems: problems.map((p) => ({ rule: 'H0', at: clip(`${at}${p.at}`), message: clip(p.message) })),
  });
  let value = given;
  if (isText(given)) {
    const text = parseText(given, LIMITS.historyBytes);
    if (!text.ok) return refused(text.problems);
    value = text.value;
  }
  const unfit = valueProblems(value, LIMITS.historyBytes);
  if (unfit.length > 0) return refused(unfit);
  if (!isText(given)) {
    let copy: string;
    try {
      copy = canonicalize(given);
    } catch (error) {
      // A class instance or `undefined` somewhere in it.
      return refused([{ rule: 'R0', at: '', message: reasonOf(error) }]);
    }
    value = JSON.parse(copy);
  }
  const problems = historySchemaProblems(kind, value);
  return problems.length > 0 ? refused(problems) : { value: value as T };
}

/** H0: each member is the canonical base64url of its octets. */
function encodingProblems(at: string, members: Readonly<Record<string, string>> | readonly string[]): HistoryProblem[] {
  const problems: HistoryProblem[] = [];
  for (const [name, text] of Object.entries(members)) {
    try {
      fromBase64url(text);
    } catch (error) {
      problems.push({ rule: 'H0', at: `${at}/${name}`, message: (error as Error).message });
    }
  }
  return problems;
}

/** H0 on the base64url values of a signed checkpoint, its protected header and signature bytes included. */
function checkpointEncodingProblems(at: string, { checkpoint, signature }: SignedCheckpoint): HistoryProblem[] {
  const { kty: _, crv: __, alg: ___, ...members } = signature.jwk;
  return [
    ...encodingProblems(`${at}/checkpoint`, { root: checkpoint.root }),
    ...encodingProblems(`${at}/signature`, { kid: signature.kid }),
    ...encodingProblems(`${at}/signature/jwk`, members as Readonly<Record<string, string>>),
    ...signature.value.split('..').flatMap((part) => encodingProblems(`${at}/signature`, { value: part })),
  ];
}

type Answer<T> = { readonly value: T } | { readonly reason: string };

/** What a log holds for one authority (spec/history.md, "The log"). */
interface LogView {
  /** The entries that count, by the digest of their checkpoint. */
  readonly counted: ReadonlyMap<string, CountedEntry>;
  /** Why the authority's other entries do not count, by the digest of their checkpoint. */
  readonly refused: ReadonlyMap<string, string>;
  readonly conflicting: number;
  readonly unrecognized: number;
}

interface CountedEntry {
  readonly loggedAt: string;
  readonly alg: string;
  readonly previousAsOf: string | undefined;
}

/** The key sets and the logs, each asked for once per key set or authority. */
class Outside {
  private readonly keySets = new Map<string, Promise<Answer<ReadonlySet<string>>>>();
  private readonly logs = new Map<string, Promise<Answer<LogView>>>();
  /** Entries of logs that may still be read. */
  private entriesLeft: number;
  private readonly maxEntries: number;

  constructor(private readonly resolvers: HistoryResolvers) {
    const given = resolvers.maxLogEntries;
    this.maxEntries = (Number.isSafeInteger(given) && given! >= 0) || given === Infinity ? given! : LIMITS.logEntries;
    this.entriesLeft = this.maxEntries;
  }

  keys(uri: string | undefined): Promise<Answer<ReadonlySet<string>>> {
    return once(this.keySets, uri ?? '', async () => {
      if (uri === undefined) return { reason: 'no key set is known for the authority' };
      if (!this.resolvers.keySet) return { reason: 'no key set resolver' };
      const listed = await listedKeys(() => this.resolvers.keySet!(uri));
      return listed === undefined ? { reason: `key set at ${uri} is not available` } : { value: listed };
    });
  }

  /** `keys` is the authority's key set: one per authority, so the answer is kept without it. */
  log(authority: string, keys: ReadonlySet<string>): Promise<Answer<LogView>> {
    return once(this.logs, authority, async () => {
      if (!this.resolvers.checkpoints) return { reason: 'no log was given' };
      const held: unknown = await this.resolvers.checkpoints(authority);
      if (!Array.isArray(held)) return { reason: 'the log is not available' };
      if (held.length > this.entriesLeft) return { reason: `the logs hold more than ${this.maxEntries} entries` };
      this.entriesLeft -= held.length;
      return readLog(Array.from(held as unknown[], heldEntry), authority, keys);
    });
  }
}

function once<T>(cache: Map<string, Promise<Answer<T>>>, key: string, ask: () => Promise<Answer<T>>): Promise<Answer<T>> {
  let pending = cache.get(key);
  if (!pending) {
    pending = ask().catch((error: unknown) => ({ reason: `resolver failed: ${reasonOf(error)}` }));
    cache.set(key, pending);
  }
  return pending;
}

interface HeldEntry {
  readonly text: unknown;
  readonly loggedAt: unknown;
}

/**
 * An entry as the resolver gave it, with a copy of its bytes: a resolver may use its buffers
 * again while the log is read. Of an entry that is too long, no more is copied than shows that.
 */
function heldEntry(entry: unknown): HeldEntry {
  const { entry: text, loggedAt } = (typeof entry === 'object' && entry !== null ? entry : {}) as Record<string, unknown>;
  return { text: text instanceof Uint8Array ? new Uint8Array(text.subarray(0, LIMITS.logEntryBytes + 1)) : text, loggedAt };
}

/**
 * Which entries of a log count (spec/history.md, "The log"), going through them in the order in
 * which the log added them. `signed_at` is not judged here: the authority's signature on a
 * checkpoint that breaks the order is a conflict whatever time it claims. A long log takes
 * seconds, so other work gets its turn in between.
 */
async function readLog(held: readonly HeldEntry[], authority: string, keys: ReadonlySet<string>): Promise<Answer<LogView>> {
  const counted = new Map<string, CountedEntry>();
  const refused = new Map<string, string>();
  const numbers = new Set<number>();
  let last: { readonly asOf: string; readonly time: number } | undefined;
  let clock = -Infinity;
  let conflicting = 0;
  let unrecognized = 0;
  for (const [i, { text, loggedAt }] of held.entries()) {
    if (i > 0 && i % ENTRIES_PER_TURN === 0) await new Promise((resolve) => setImmediate(resolve));
    if (typeof loggedAt !== 'string' || !isInstant(loggedAt)) return { reason: 'the log gave an entry without a valid time' };
    if (!isText(text)) return { reason: 'the log gave an entry without its text' };
    const added = instant(loggedAt);
    if (added < clock) return { reason: "the log's entries are not in the order of their times" };
    clock = added;
    const own = ownCheckpoint(text, authority, keys);
    if (own === undefined) {
      unrecognized += 1;
      continue;
    }
    const { checkpoint, digest, alg } = own;
    if (counted.has(digest)) continue;
    const time = instant(checkpoint.as_of);
    let why: string | undefined;
    if (time > added + LIMITS.logSkewMs) why = `it is as of ${checkpoint.as_of}, after the log added it at ${loggedAt}`;
    else if (last !== undefined && time <= last.time) why = `an entry added before it is as of ${last.asOf}`;
    else if (numbers.has(checkpoint.number)) why = `an entry added before it has the number ${checkpoint.number}`;
    if (why !== undefined) {
      conflicting += 1;
      refused.set(digest, why);
      continue;
    }
    counted.set(digest, { loggedAt, alg, previousAsOf: last?.asOf });
    numbers.add(checkpoint.number);
    last = { asOf: checkpoint.as_of, time };
  }
  return { value: { counted, refused, conflicting, unrecognized } };
}

/** Entries of a log read before other work gets a turn. */
const ENTRIES_PER_TURN = 50;

/**
 * A signed checkpoint of this authority in its RFC 8785 form, signed with a key of its key
 * set; `undefined` for anything else. Text beyond `LIMITS.logEntryBytes` is no signed
 * checkpoint: the schema bounds every member below that.
 */
function ownCheckpoint(
  text: string | Uint8Array,
  authority: string,
  keys: ReadonlySet<string>,
): { readonly checkpoint: SignedCheckpoint['checkpoint']; readonly digest: string; readonly alg: string } | undefined {
  if (isLongerThan(text, LIMITS.logEntryBytes)) return undefined;
  const read = readDocument<SignedCheckpoint>('signedCheckpoint', text, '');
  if (!('value' in read)) return undefined;
  const { checkpoint, signature } = read.value;
  if (checkpoint.authority_id !== authority || signature.signer !== authority || !keys.has(signature.kid)) return undefined;
  const octets = typeof text === 'string' ? Buffer.from(text, 'utf8') : text;
  if (!Buffer.from(canonicalize(read.value), 'utf8').equals(octets)) return undefined;
  if (checkpointEncodingProblems('', read.value).length > 0) return undefined;
  const digest = digestOf(checkpoint);
  return signatureProblems(read.value, digest).length > 0 ? undefined : { checkpoint, digest, alg: signature.alg };
}
