/**
 * Test-side tools for the history extension. They follow spec/history.md directly and use
 * node:crypto, so the tests build trees, checkpoints, proofs and logs without the verifier
 * under test.
 */
import { constants, createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { HistoryResolvers, HistoryResult, HistoryRuleId, Jwk, JwkSet, LogEntry } from '../src/index';
import {
  VECTORS_URL,
  attest,
  base64url,
  didKeysOf,
  didResolver,
  digest,
  exampleKey,
  formatProblems,
  instructionMembers,
  jcs,
  keySetResolver,
  readExample,
  readKeySets,
  rechain,
  signStatement,
  thumbprint,
  type ConsentRecord,
  type Signature,
} from './helpers';

export const HISTORY_PROFILE = 'https://grantmark.example/spec/consent-authority-history/0.1.0';
export const HISTORY_URL = new URL('history/', VECTORS_URL);
export const AUTHORITY = 'https://authority.example';
export const SUCCESSOR = 'https://successor-authority.example';

export const HISTORY_RULE_IDS: readonly HistoryRuleId[] = ['H0', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'H7', 'limit', 'internal'];

export interface Leaf {
  record_uri: string;
  seq: number;
  digest: string;
  salt: string;
}

export interface Checkpoint {
  profile: string;
  authority_id: string;
  number: number;
  as_of: string;
  root: string;
}

export interface CheckpointSignature {
  signer: string;
  signed_at: string;
  alg: string;
  jwk: Jwk;
  kid: string;
  value: string;
}

export interface SignedCheckpoint {
  checkpoint: Checkpoint;
  signature: CheckpointSignature;
}

export interface HistoryProof {
  profile: string;
  leaf: Leaf;
  path: string[];
  signed_checkpoint: SignedCheckpoint;
}

export interface Commitment {
  seq: number;
  digest: string;
}

// ---------------------------------------------------------------------------------------
// Time

/** RFC 3339 in UTC, without fractional seconds when they are zero. */
export function instant(ms: number): string {
  return new Date(ms).toISOString().replace('.000Z', 'Z');
}

/** The instant `ms` milliseconds after `at`. */
export function plus(at: string, ms: number): string {
  return instant(Date.parse(at) + ms);
}

// ---------------------------------------------------------------------------------------
// The tree

const sha256 = (...parts: readonly (Uint8Array | string)[]): Buffer => {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
};

/** The index of a record: SHA-256 of its `record_uri`. */
export function indexOf(recordUri: string): Buffer {
  return sha256(recordUri);
}

/** Bit `i` of an index; bit 0 is the most significant bit of its first octet. */
export function bitOf(index: Uint8Array, i: number): 0 | 1 {
  return ((index[i >> 3]! >> (7 - (i & 7))) & 1) as 0 | 1;
}

export function leafHash(leaf: Leaf): Buffer {
  return sha256(Uint8Array.of(0), jcs(leaf));
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Buffer {
  return sha256(Uint8Array.of(1), left, right);
}

export interface Tree {
  readonly root: Buffer;
  /** The path of every record by its `record_uri`, the leaf's sibling first. */
  readonly paths: ReadonlyMap<string, string[]>;
}

/**
 * The tree of spec/history.md ("The tree"). `emptyPlace` gives the octets of a place without a
 * leaf, named by the bits from the root down to it; random ones by default. `hashOf` is the hash
 * of a leaf; the tests of dishonest trees put another one there.
 */
export function buildTree(
  leaves: readonly Leaf[],
  emptyPlace: (place: string) => Uint8Array = () => randomBytes(32),
  hashOf: (leaf: Leaf) => Uint8Array = leafHash,
): Tree {
  const paths = new Map<string, string[]>(leaves.map((leaf) => [leaf.record_uri, []]));
  if (paths.size !== leaves.length) throw new Error('two leaves for one record');
  const subtree = (group: readonly Leaf[], place: string): Uint8Array => {
    const [first] = group;
    if (first === undefined) return emptyPlace(place);
    if (group.length === 1) return hashOf(first);
    const side = (bit: 0 | 1) => group.filter((leaf) => bitOf(indexOf(leaf.record_uri), place.length) === bit);
    const [zero, one] = [side(0), side(1)];
    const [left, right] = [subtree(zero, `${place}0`), subtree(one, `${place}1`)];
    for (const leaf of zero) paths.get(leaf.record_uri)!.push(base64url(right));
    for (const leaf of one) paths.get(leaf.record_uri)!.push(base64url(left));
    return nodeHash(left, right);
  };
  return { root: Buffer.from(subtree(leaves, '')), paths };
}

/** The hash that `path` leads to from `start`, along the bits of `recordUri`'s index. */
export function foldPath(recordUri: string, start: Uint8Array, path: readonly string[]): Buffer {
  const index = indexOf(recordUri);
  return path.reduce<Buffer>((hash, item, i) => {
    const sibling = Buffer.from(item, 'base64url');
    return bitOf(index, path.length - 1 - i) === 0 ? nodeHash(hash, sibling) : nodeHash(sibling, hash);
  }, Buffer.from(start));
}

// ---------------------------------------------------------------------------------------
// Records and their heads

export function commitmentTo(record: ConsentRecord, seq: number): Commitment {
  return { seq, digest: digest(record.state.events[seq - 1]) };
}

/** The `seq` of the last event recorded at or before `asOf`. */
export function headSeq(record: ConsentRecord, asOf: string): number {
  const head = record.state.events.findLast((event) => Date.parse(event.recorded_at) <= Date.parse(asOf));
  if (head === undefined) throw new Error(`no event by ${asOf}`);
  return head.seq;
}

export function leafOf(record: ConsentRecord, seq: number, salt: Uint8Array = randomBytes(16)): Leaf {
  return { record_uri: record.record_uri, ...commitmentTo(record, seq), salt: base64url(salt) };
}

/** Leaves of invented records, so that a tree holds more than one. */
export function neighbours(count = 7): Leaf[] {
  return Array.from({ length: count }, (_, i) => ({
    record_uri: `${AUTHORITY}/v1/consent-records/neighbour_${i}`,
    seq: 1 + i,
    digest: base64url(randomBytes(32)),
    salt: base64url(randomBytes(16)),
  }));
}

/** The record with one more event, a correction by the serving authority, signed again. */
export function withCorrection(record: ConsentRecord, recordedAt: string, note = 'Typo in a note.'): ConsentRecord {
  const copy = structuredClone(record);
  const last = copy.state.events.at(-1)!;
  copy.state.events.push({
    seq: last.seq + 1,
    type: 'correction',
    recorded_at: recordedAt,
    effective_at: recordedAt,
    actor: copy.authority.id,
    channel: 'system',
    ref_seq: last.seq,
    note,
    prev_digest: null,
  });
  return attest(rechain(copy));
}

/**
 * The record, by default the example, as a dishonest authority would rewrite it: the participant's withdrawal (event 7,
 * the last) is gone, the state says what follows from the other events, and the record is signed
 * again. It passes R0 to R20.
 */
export function withoutWithdrawal(original: ConsentRecord = readExample()): ConsentRecord {
  const record = structuredClone(original);
  record.state.events.pop();
  const states = record.state['term_states'] as { term_id: string; status: string; since: string }[];
  Object.assign(states.find((state) => state.term_id === 't-voice-ads')!, { status: 'in_force', since: '2026-10-01T00:00:00Z' });
  Object.assign(record.state['freshness'] as object, { next_change_at: '2027-04-01T00:00:00Z' });
  return attest(record);
}

/**
 * The example in the charge of an authority with another id, every version, event and attestation
 * signed again. It passes R0 to R20.
 */
export function withAuthorityId(id: string): ConsentRecord {
  const record = JSON.parse(JSON.stringify(readExample()).replaceAll(`"${AUTHORITY}"`, JSON.stringify(id))) as ConsentRecord;
  const signAgain = (signature: Signature, kind: 'agreement' | 'event_instruction', covered: string): Signature => ({
    ...signature,
    ...signStatement(record, kind, covered, signature.signer, signature.signed_at),
  });
  let previous: string | undefined;
  for (const version of record.agreements) {
    if (previous !== undefined) version.agreement['previous_version_digest'] = previous;
    previous = digest(version.agreement);
    version.agreement_digest.value = previous;
    version.signatures = version.signatures.map((signature) => signAgain(signature, 'agreement', digest(version.agreement)));
  }
  for (const event of record.state.events) {
    if (event.type === 'issued' || event.type === 'version_added') event.ref_digest = digest(record.agreements[(event['version'] as number) - 1]);
    if (event.actor_signature !== undefined) event.actor_signature = signAgain(event.actor_signature, 'event_instruction', digest(instructionMembers(event)));
  }
  return attest(rechain(record));
}

/** A record of the test vectors, parsed. */
export function readVectorRecord(file: string): ConsentRecord {
  return JSON.parse(readFileSync(new URL(file, VECTORS_URL), 'utf8')) as ConsentRecord;
}

// ---------------------------------------------------------------------------------------
// Checkpoints

export interface SigningKey {
  readonly alg: string;
  readonly privateKey: KeyObject;
  readonly jwk: Jwk;
  readonly kid: string;
}

export const ALGORITHMS = ['Ed25519', 'ES256', 'ES384', 'PS256', 'ML-DSA-65'] as const;

/** A new key for any algorithm of the profile; `rsa` sets the size of an RSA key and its exponent. */
export function newKey(alg: (typeof ALGORITHMS)[number], rsa: { modulusLength: number; publicExponent?: number } = { modulusLength: 2048 }): SigningKey {
  const pair =
    alg === 'ES256'
      ? generateKeyPairSync('ec', { namedCurve: 'P-256' })
      : alg === 'ES384'
        ? generateKeyPairSync('ec', { namedCurve: 'P-384' })
        : alg === 'PS256'
          ? generateKeyPairSync('rsa', rsa)
          : alg === 'ML-DSA-65'
            ? generateKeyPairSync('ml-dsa-65')
            : generateKeyPairSync('ed25519');
  const exported = pair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const jwk = (alg === 'ML-DSA-65' ? { kty: 'AKP', alg, pub: exported['pub'] } : exported) as Jwk;
  return { alg, privateKey: pair.privateKey, jwk, kid: thumbprint(jwk) };
}

/** The example Ed25519 key of an authority, which key-sets.json lists. */
export function authorityKey(authorityId: string): SigningKey {
  return { alg: 'Ed25519', ...exampleKey(authorityId) };
}

/** The protected header for a key, padded with spaces to `octets`; JSON allows them. */
export function headerOf(key: SigningKey, octets = 0): string {
  return JSON.stringify({ alg: key.alg, b64: false, crit: ['b64'], kid: key.kid }).padEnd(octets, ' ');
}

function signOctets(key: SigningKey, data: Buffer): Buffer {
  if (key.alg === 'ES256') return sign('sha256', data, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  if (key.alg === 'ES384') return sign('sha384', data, { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
  if (key.alg === 'PS256') return sign('sha256', data, { key: key.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
  return sign(null, data, key.privateKey);
}

export interface Signing {
  readonly key?: SigningKey;
  /** By default ten seconds after `as_of`. */
  readonly signedAt?: string;
  readonly signer?: string;
  /** The statement to sign in place of the right one, which it gets. */
  readonly statement?: (right: Record<string, unknown>) => Record<string, unknown>;
  /** The protected header to use in place of the right one, as text. */
  readonly header?: string;
}

export function signCheckpoint(checkpoint: Checkpoint, options: Signing = {}): SignedCheckpoint {
  const key = options.key ?? authorityKey(checkpoint.authority_id);
  const signer = options.signer ?? checkpoint.authority_id;
  const signedAt = options.signedAt ?? plus(checkpoint.as_of, 10_000);
  const right = {
    profile: checkpoint.profile,
    authority_id: checkpoint.authority_id,
    statement: 'history_checkpoint',
    digest: digest(checkpoint),
    signer,
    signed_at: signedAt,
  };
  const header = base64url(Buffer.from(options.header ?? headerOf(key)));
  const signature = signOctets(key, Buffer.from(`${header}.${jcs(options.statement?.(right) ?? right)}`, 'utf8'));
  return {
    checkpoint,
    signature: { signer, signed_at: signedAt, alg: key.alg, jwk: key.jwk, kid: key.kid, value: `${header}..${base64url(signature)}` },
  };
}

export function newCheckpoint(number: number, asOf: string, root: Uint8Array = randomBytes(32), authorityId = AUTHORITY): Checkpoint {
  return { profile: HISTORY_PROFILE, authority_id: authorityId, number, as_of: asOf, root: base64url(root) };
}

export interface Made {
  readonly proof: HistoryProof;
  readonly signed: SignedCheckpoint;
  readonly entry: LogEntry;
}

export interface Making extends Signing {
  readonly authorityId?: string;
  /** The event the leaf names, by default the record's head at `asOf`. */
  readonly seq?: number;
  /** The leaves of other records. */
  readonly others?: readonly Leaf[];
}

/**
 * The log's entry for a signed checkpoint, its RFC 8785 form, added a minute after `as_of` unless
 * `loggedAt` says otherwise.
 */
export function logged(signed: SignedCheckpoint, loggedAt = plus(signed.checkpoint.as_of, 60_000)): LogEntry {
  return { entry: jcs(signed), loggedAt };
}

/** The ways a resolver may hand over the text of an entry. They must never make a difference. */
export const ENTRY_FORMS: readonly (readonly [string, (text: string) => string | Uint8Array])[] = [
  ['a string', (text) => text],
  ['bytes', (text) => new TextEncoder().encode(text)],
  ['a Buffer', (text) => Buffer.from(text, 'utf8')],
  // A view of a part of a larger buffer, as a network library may hand it over.
  ['bytes inside a larger buffer', (text) => new Uint8Array(Buffer.concat([Buffer.from('{"'), Buffer.from(text, 'utf8'), Buffer.from('"}')])).subarray(2, 2 + Buffer.byteLength(text))],
];

/** `log` with the text of every entry in another form. */
export function inForm(log: readonly LogEntry[], form: (text: string) => string | Uint8Array): LogEntry[] {
  return log.map((item) => ({ ...item, entry: form(item.entry as string) }));
}

/** A checkpoint over a tree that holds the record's head, the record's proof and the log's entry. */
export function makeCheckpoint(record: ConsentRecord, number: number, asOf: string, options: Making = {}): Made {
  const leaf = leafOf(record, options.seq ?? headSeq(record, asOf));
  const { root, paths } = buildTree([leaf, ...(options.others ?? neighbours())]);
  return madeOf(leaf, paths.get(leaf.record_uri)!, root, number, asOf, options);
}

/** As `makeCheckpoint`, with a root and a path made elsewhere. */
export function madeOf(leaf: Leaf, path: string[], root: Uint8Array, number: number, asOf: string, options: Making = {}): Made {
  const signed = signCheckpoint(newCheckpoint(number, asOf, root, options.authorityId), options);
  return { proof: { profile: HISTORY_PROFILE, leaf, path, signed_checkpoint: signed }, signed, entry: logged(signed) };
}

/** A deep copy that `edit` has changed. */
export function edited<T>(value: T, edit: (copy: T) => void): T {
  const copy = structuredClone(value);
  edit(copy);
  return copy;
}

const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * The same octets in a spelling that is not canonical: an unused bit of the last character is set.
 * Of a JWS, `<header>..<signature>`, the signature is spelled differently.
 */
export function otherPadBits(text: string): string {
  const [header, signature] = text.split('..');
  if (signature !== undefined) return `${header}..${otherPadBits(signature)}`;
  if (text.length % 4 < 2) throw new Error('no unused bits');
  const other = text.slice(0, -1) + BASE64URL[BASE64URL.indexOf(text.at(-1)!) + 1];
  if (!Buffer.from(other, 'base64url').equals(Buffer.from(text, 'base64url'))) throw new Error(`${text} was not canonical`);
  return other;
}

// ---------------------------------------------------------------------------------------
// Resolvers

/** The authority that the text of an entry names, if it can be read at all. */
function authorityNamedBy(entry: string | Uint8Array): unknown {
  try {
    const value = JSON.parse(typeof entry === 'string' ? entry : Buffer.from(entry).toString('utf8')) as Partial<SignedCheckpoint> | null;
    return value?.checkpoint?.authority_id;
  } catch {
    return undefined;
  }
}

/** A log that holds `entries` and lists for an authority those that name it. */
export function logResolver(entries: readonly LogEntry[]): NonNullable<HistoryResolvers['checkpoints']> {
  return async (authorityId) => entries.filter((item) => authorityNamedBy(item.entry) === authorityId);
}

/** A log that lists `entries` for every authority, whatever they say. */
export function listing(entries: readonly LogEntry[]): NonNullable<HistoryResolvers['checkpoints']> {
  return async () => entries;
}

/** Everything a full verification of `record` needs: key sets, the DIDs' keys and, if given, a log. */
export function resolversFor(
  record: ConsentRecord,
  entries?: readonly LogEntry[],
  sets: Readonly<Record<string, JwkSet>> = readKeySets(),
): HistoryResolvers {
  const base = { keySet: keySetResolver(sets), did: didResolver(didKeysOf(record)) };
  return entries === undefined ? base : { ...base, checkpoints: logResolver(entries) };
}

/** The key sets of key-sets.json, the serving authority's with `jwk` too. */
export function keySetsWithKey(jwk: Jwk): Record<string, JwkSet> {
  const sets = readKeySets();
  const uri = `${AUTHORITY}/.well-known/jwks.json`;
  return { ...sets, [uri]: { keys: [...sets[uri]!.keys, jwk] } };
}

// ---------------------------------------------------------------------------------------
// Test vectors

export interface HistoryCase {
  readonly id: string;
  readonly description: string;
  readonly record: string;
  readonly commitment?: unknown;
  readonly proofs?: readonly string[];
  readonly log?: string;
  readonly expect: string;
}

export interface HistoryIndex {
  readonly profile: string;
  readonly count: number;
  readonly cases: readonly HistoryCase[];
}

export interface TreeVector {
  readonly id: string;
  readonly root: string;
  readonly leaves: readonly { readonly leaf: Leaf; readonly index: string; readonly leaf_hash: string; readonly path: readonly string[] }[];
  readonly empty_places: Readonly<Record<string, string>>;
}

export function readHistoryIndex(): HistoryIndex {
  return JSON.parse(readFileSync(new URL('index.json', HISTORY_URL), 'utf8')) as HistoryIndex;
}

export function readTrees(): readonly TreeVector[] {
  return (JSON.parse(readFileSync(new URL('tree.json', HISTORY_URL), 'utf8')) as { trees: TreeVector[] }).trees;
}

/** A file of the vectors as raw bytes, in a plain Uint8Array (not a Buffer). */
export function readVectorBytes(file: string): Uint8Array {
  return new Uint8Array(readFileSync(new URL(file, VECTORS_URL)));
}

export function readLogFile(file: string): { logged_at?: string; entry: string }[] {
  return JSON.parse(readFileSync(new URL(file, VECTORS_URL), 'utf8')) as { logged_at?: string; entry: string }[];
}

// ---------------------------------------------------------------------------------------
// Results

export function rulesOf(result: HistoryResult): string[] {
  return [...new Set(result.problems.map((problem) => problem.rule))].sort();
}

/** What a result says, for the message of a failed expectation. */
export function describeResult(result: HistoryResult): string {
  return [
    `record: ${result.record.valid ? 'valid' : formatProblems(result.record.problems)}`,
    ...result.problems.map((p) => `${p.rule} ${p.at}: ${p.message}`),
    ...result.unchecked.map((u) => `unchecked ${u.at}: ${u.reason}`),
    ...result.proofs.map((p) => `verified ${p.at}`),
    ...(result.commitment === undefined ? [] : ['verified /commitment']),
  ].join('\n');
}
