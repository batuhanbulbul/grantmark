/**
 * Verifies a consent authority record file.
 *
 * usage: npm run verify-record -- <record.json> [--public] [--key-sets <file.json>]
 *        [--timestamp-trust <file.pem>] [--require-pq-attestation]
 *        [--commitment <file.json>] [--history-proof <file.json>]... [--log <file.json>]...
 *   --public    also verify the public view (the record without `disclosures`), if the file has the full one
 *   --key-sets  a JSON file mapping each `keys_uri` to its JWK Set, for the authority key set check
 *   --timestamp-trust  a PEM file of the certificates you trust as time-stamping authorities, for
 *               the time-stamp token check; without it no token is verified
 *   --require-pq-attestation  fail a record whose authority attestation is not quantum-resistant;
 *               it judges no other signature
 *   --commitment     the `record_commitment` of an asset, to check against the record's history
 *                    (spec/history.md)
 *   --history-proof  a history proof of the record; give it once per proof
 *   --log       what a log you trust holds: a JSON array of `{"logged_at", "entry"}` in the order
 *               in which the log added them, `entry` being the entry's text; without it, or
 *               without --key-sets, no history proof is verified. For a record that was handed
 *               over, one file holds the entries of every authority. When an authority uses
 *               several logs, give it once for each log of the proofs' checkpoints: a proof that
 *               fails in one of them fails (spec/history.md, "Several logs"). Proofs whose
 *               checkpoints have different logs need a run each.
 *
 * Exit status: 0 when no problem is found, 1 when one is, 2 on a usage or read error. What could
 * not be checked is listed as `not checked` and does not change the status.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseText } from './ijson';
import { toPublicView } from './check';
import { verifyHistory } from './history';
import type { CheckpointLog, HistoryResolvers, HistoryResult, JwkSet, LogEntry, VerifyResult } from './types';
import { verifyRecord } from './verify';

const USAGE =
  'usage: verify-record <record.json> [--public] [--key-sets <file.json>] [--timestamp-trust <file.pem>] [--require-pq-attestation] ' +
  '[--commitment <file.json>] [--history-proof <file.json>]... [--log <file.json>]...';

const VALUE_OPTIONS: ReadonlySet<string> = new Set(['--key-sets', '--timestamp-trust', '--commitment', '--log', '--history-proof']);

async function main(args: string[]): Promise<number> {
  let file: string | undefined;
  const single = new Map<string, string>();
  const proofFiles: string[] = [];
  const logFiles: string[] = [];
  let publicView = false;
  let requirePq = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--public') publicView = true;
    else if (arg === '--require-pq-attestation') requirePq = true;
    else if (arg !== undefined && VALUE_OPTIONS.has(arg)) {
      const value = args[++i];
      if (value === undefined) return usage(`${arg} names no file`);
      if (arg === '--history-proof') proofFiles.push(value);
      else if (arg === '--log') {
        if (logFiles.some((name) => resolve(name) === resolve(value))) return usage(`--log is given twice for ${value}`);
        logFiles.push(value);
      }
      // Only the last would be read, and what the others say would be lost without a word.
      else if (single.has(arg)) return usage(`${arg} is given twice`);
      else single.set(arg, value);
    } else if (arg !== undefined && !arg.startsWith('--') && file === undefined) file = arg;
    else return usage(`unexpected argument: ${arg}`);
  }
  if (file === undefined) return usage('no record file given');
  const keySetsFile = single.get('--key-sets');
  const trustFile = single.get('--timestamp-trust');
  const commitmentFile = single.get('--commitment');
  if (logFiles.length > 0 && proofFiles.length === 0) return usage('--log is of use only with --history-proof');

  let bytes: Uint8Array;
  let commitment: Uint8Array | undefined;
  let proofs: Uint8Array[];
  let resolvers: HistoryResolvers = {};
  try {
    bytes = readFileSync(file);
    if (keySetsFile !== undefined) {
      const sets = JSON.parse(readFileSync(keySetsFile, 'utf8')) as Record<string, JwkSet>;
      resolvers = { ...resolvers, keySet: async (uri) => (Object.hasOwn(sets, uri) ? sets[uri] : undefined) };
    }
    if (trustFile !== undefined) {
      const certificates = pemCertificates(readFileSync(trustFile, 'utf8'));
      if (certificates.length === 0) throw new Error(`${trustFile} holds no PEM certificate`);
      resolvers = { ...resolvers, timestampTrust: certificates };
    }
    commitment = commitmentFile === undefined ? undefined : readFileSync(commitmentFile);
    proofs = proofFiles.map((name) => readFileSync(name));
    const logs = logFiles.map((name): CheckpointLog => {
      const log: unknown = JSON.parse(readFileSync(name, 'utf8'));
      if (!Array.isArray(log)) throw new Error(`${name} is not a JSON array`);
      return { name, trusted: true, checkpoints: async (authorityId) => entriesOf(log, authorityId) };
    });
    const checkpoints = logs[0]?.checkpoints;
    // Nothing here says which logs the authority's policy names.
    if (logs.length > 1) resolvers = { ...resolvers, logs: async () => ({ complete: false, logs }) };
    else if (checkpoints !== undefined) resolvers = { ...resolvers, checkpoints };
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n`);
    return 2;
  }

  const history = commitment === undefined && proofs.length === 0 ? undefined : await verifyHistory(bytes, { commitment, proofs }, resolvers);
  const given = history?.record ?? (await verifyRecord(bytes, resolvers));
  const parsed = parseText(bytes);
  const isRecord = parsed.ok && typeof parsed.value === 'object' && parsed.value !== null && !Array.isArray(parsed.value);
  const results: [string, VerifyResult][] = [[isRecord ? `${given.view} view` : 'record', given]];
  if (publicView && parsed.ok && given.view === 'full') results.push(['public view', await verifyRecord(toPublicView(parsed.value), resolvers)]);
  let ok = true;
  const notChecked = new Set<string>();
  for (const [name, result] of results) {
    ok &&= result.valid;
    console.log(`${name}: ${result.valid ? 'OK' : `${result.problems.length} problem(s)`}`);
    for (const p of result.problems) console.log(`  ${p.rule} ${p.at || '/'}: ${p.message}`);
    for (const u of result.unchecked) notChecked.add(`${u.check.kind} at ${u.check.at}: ${u.reason}`);
  }
  for (const line of notChecked) console.log(`not checked: ${line}`);
  for (const t of results[0]![1].timestamps) {
    const chain = t.chain.length === 0 ? 'its certificate is trusted itself' : `certificates signed with ${t.chain.join(', ')}`;
    console.log(
      `time-stamp at ${t.at}: ${t.time} by ${t.tsa}, signed with ${t.alg}, ${chain}, ${t.quantumResistant ? 'quantum-resistant' : 'not quantum-resistant'}`,
    );
  }
  const signatures = results[0]![1].signatures;
  const attestation = signatures.find((s) => s.at === '/authority_attestation');
  if (attestation !== undefined) {
    const classical = signatures.filter((s) => !s.quantumResistant).length;
    console.log(`signatures: ${signatures.length}, of which ${classical} not quantum-resistant; attestation ${attestation.alg}`);
    const versions = new Map<number, Set<string>>();
    for (const s of signatures) {
      const match = /^\/agreements\/(\d+)\//.exec(s.at);
      if (match === null) continue;
      const version = Number(match[1]) + 1;
      versions.set(version, (versions.get(version) ?? new Set()).add(s.alg));
    }
    for (const [version, algs] of versions) console.log(`  version ${version} signed with ${[...algs].join(', ')}`);
    if (requirePq && !attestation.quantumResistant) {
      ok = false;
      console.log(`the attestation is signed with ${attestation.alg}, which is not quantum-resistant`);
    }
  }
  if (history !== undefined) {
    ok &&= history.valid;
    printHistory(history);
  }
  if (results[0]?.[1].example) console.log('note: example record; it conveys no consent');
  return ok ? 0 : 1;
}

function printHistory(history: HistoryResult): void {
  for (const p of history.problems) console.log(`  ${p.rule} ${p.at || '/'}: ${p.message}`);
  for (const u of history.unchecked) console.log(`not checked: history evidence at ${u.at}: ${u.reason}`);
  const c = history.commitment;
  if (c !== undefined) {
    const next = c.nextRecordedAt === undefined ? 'no event follows' : `the next event was recorded at ${c.nextRecordedAt}`;
    console.log(`commitment: matches the history up to event ${c.seq}, recorded at ${c.recordedAt}; ${next}`);
  }
  for (const p of history.proofs) {
    const several = p.logs !== undefined;
    const before = p.previousAsOf === undefined ? `the first in the log${several ? 's' : ''}` : `the one before it as of ${p.previousAsOf}`;
    const since = several ? `first logged at ${p.loggedAt}` : `in the log since ${p.loggedAt}`;
    console.log(
      `history proof at ${p.at}: checkpoint ${p.number} of ${p.authorityId}, as of ${p.asOf} (${before}), ${since}, ` +
        `signed with ${p.alg}, fixes the history up to event ${p.seq}; ${p.laterEvents} later events`,
    );
    if (p.conflictingEntries + p.unrecognizedEntries > 0) {
      console.log(`  log entries that do not count: ${p.conflictingEntries} conflicting, ${p.unrecognizedEntries} not recognized as the authority's`);
    }
    for (const log of p.logs?.checked ?? []) console.log(`  counts in ${log.name}, added ${log.loggedAt}`);
  }
  if (history.proofs.length > 0) console.log("note: an authority may use other logs than those given; its continuity policy names them");
}

/**
 * The entries of a log file, in its order. Those that name another authority are left out;
 * one that cannot be read stays, for the verifier to count as not recognized.
 */
function entriesOf(log: readonly unknown[], authorityId: string): LogEntry[] {
  return log
    .map((item) => {
      const { logged_at: loggedAt, entry } = (item ?? {}) as Record<string, unknown>;
      return { loggedAt, entry } as LogEntry;
    })
    .filter(({ entry }) => [undefined, authorityId].includes(claimedAuthority(entry)));
}

function claimedAuthority(entry: unknown): string | undefined {
  try {
    const id = (JSON.parse(entry as string) as { checkpoint: { authority_id: unknown } }).checkpoint.authority_id;
    return typeof id === 'string' ? id : undefined;
  } catch {
    return undefined;
  }
}

/** The standard base64 DER of each certificate in a PEM text. */
function pemCertificates(text: string): string[] {
  const found = text.matchAll(/-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]*?)-----END CERTIFICATE-----/g);
  return [...found].map((match) => match[1]!.replace(/\s+/g, ''));
}

function usage(message: string): number {
  process.stderr.write(`${message}\n${USAGE}\n`);
  return 2;
}

process.exitCode = await main(process.argv.slice(2));
