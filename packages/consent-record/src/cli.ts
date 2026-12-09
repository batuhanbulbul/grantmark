/**
 * Verifies a consent authority record file.
 *
 * usage: npm run verify-record -- <record.json> [--public] [--key-sets <file.json>]
 *        [--timestamp-trust <file.pem>] [--require-pq-attestation]
 *   --public    also verify the public view (the record without `disclosures`)
 *   --key-sets  a JSON file mapping each `keys_uri` to its JWK Set, for the authority key set check
 *   --timestamp-trust  a PEM file of the certificates you trust as time-stamping authorities, for
 *               the time-stamp token check; without it no token is verified
 *   --require-pq-attestation  fail a record whose authority attestation is not quantum-resistant;
 *               it judges no other signature
 *
 * Exit status: 0 when every view verifies, 1 when a problem is found, 2 on a usage or read error.
 */
import { readFileSync } from 'node:fs';
import { parseText } from './ijson';
import { toPublicView } from './check';
import type { JwkSet, Resolvers, VerifyResult } from './types';
import { verifyRecord } from './verify';

const USAGE =
  'usage: verify-record <record.json> [--public] [--key-sets <file.json>] [--timestamp-trust <file.pem>] [--require-pq-attestation]';

async function main(args: string[]): Promise<number> {
  let file: string | undefined;
  let keySetsFile: string | undefined;
  let trustFile: string | undefined;
  let publicView = false;
  let requirePq = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--public') publicView = true;
    else if (arg === '--require-pq-attestation') requirePq = true;
    else if (arg === '--key-sets') keySetsFile = args[++i];
    else if (arg === '--timestamp-trust') trustFile = args[++i];
    else if (arg !== undefined && !arg.startsWith('--') && file === undefined) file = arg;
    else return usage(`unexpected argument: ${arg}`);
  }
  if (file === undefined) return usage('no record file given');

  let bytes: Uint8Array;
  let resolvers: Resolvers = {};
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
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n`);
    return 2;
  }

  const results: [string, VerifyResult][] = [['full view', await verifyRecord(bytes, resolvers)]];
  if (publicView) {
    const parsed = parseText(bytes);
    if (parsed.ok) results.push(['public view', await verifyRecord(toPublicView(parsed.value), resolvers)]);
  }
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
  if (results[0]?.[1].example) console.log('note: example record; it conveys no consent');
  return ok ? 0 : 1;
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
