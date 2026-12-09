import { spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { REPO_ROOT, exampleKey, findCase, findValidVector, isUtf8, readExample, readKeySets } from './helpers';
import { fixtureText, makeToken, privateKey, stampRecord, subjectOf, tsa, type Tsa } from './tsa-helpers';

// The CLI: `<record.json>` checks the full view; `--public` also checks the public view;
// `--key-sets <file>` runs the authority key set checks with key sets keyed by keys_uri;
// `--timestamp-trust <pem>` verifies time-stamp tokens against the certificates of a PEM file.
// Exit codes: 0 no problem, 1 problems, 2 usage or file error. Only `full view: OK`,
// `public view: OK` and rule ids are asserted word for word.

const CLI = join(REPO_ROOT, 'packages', 'consent-record', 'src', 'cli.ts');
const EXAMPLE = 'spec/examples/digital-double.example.json';
const KEY_SETS = 'spec/test-vectors/key-sets.json';
const AUTHORITY_KEYS = 'https://authority.example/.well-known/jwks.json';
const TIMEOUT = 60_000;

interface Run {
  readonly status: number | null;
  readonly output: string;
}

function cli(...args: string[]): Run {
  const result = spawnSync(process.execPath, ['--import', 'tsx', CLI, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: TIMEOUT,
  });
  return { status: result.status, output: `${result.stdout}\n${result.stderr}` };
}

/** Lines that say an authority key set check was not run. */
const keySetNotChecked = (output: string) =>
  output.split(/\r?\n/).filter((line) => /not checked/i.test(line) && /key[ _-]?set|jwks/i.test(line));

const vectorPath = (file: string) => `spec/test-vectors/${file}`;

const scratch = mkdtempSync(join(tmpdir(), 'consent-record-cli-'));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

describe('verify-record CLI', () => {
  it(
    'checks the full view of the example',
    () => {
      const run = cli(EXAMPLE);
      expect(run.status, run.output).toBe(0);
      expect(run.output).toContain('full view: OK');
    },
    TIMEOUT,
  );

  it(
    'checks the public view too with --public',
    () => {
      const run = cli('--public', EXAMPLE);
      expect(run.status, run.output).toBe(0);
      expect(run.output).toContain('full view: OK');
      expect(run.output).toContain('public view: OK');
    },
    TIMEOUT,
  );

  it(
    'exits 1 and names the rule for a record with a problem',
    () => {
      const vector = findCase('R6');
      const run = cli(vectorPath(vector.file));
      expect(run.status, run.output).toBe(1);
      expect(run.output).toContain('R6');
      expect(run.output).not.toContain('full view: OK');
    },
    TIMEOUT,
  );

  it(
    'reads the file as bytes: text that is not UTF-8 is R0',
    () => {
      const vector = findCase('R0', (bytes) => !isUtf8(bytes));
      const run = cli(vectorPath(vector.file));
      expect(run.status, run.output).toBe(1);
      expect(run.output).toContain('R0');
    },
    TIMEOUT,
  );

  it(
    'exits 2 for a file that does not exist',
    () => {
      const run = cli('spec/examples/no-such-record.json');
      expect(run.status, run.output).toBe(2);
    },
    TIMEOUT,
  );

  it(
    'exits 2 without arguments',
    () => {
      const run = cli();
      expect(run.status, run.output).toBe(2);
    },
    TIMEOUT,
  );

  it(
    'runs the authority key set checks with --key-sets',
    () => {
      const without = cli(EXAMPLE);
      expect(without.status, without.output).toBe(0);
      expect(keySetNotChecked(without.output).length, without.output).toBeGreaterThan(0);

      const run = cli('--key-sets', KEY_SETS, EXAMPLE);
      expect(run.status, run.output).toBe(0);
      expect(run.output).toContain('full view: OK');
      expect(keySetNotChecked(run.output), run.output).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    'exits 1 with R20 when the key set lacks the attestation key',
    () => {
      const sets = readKeySets();
      const kid = exampleKey('https://authority.example').kid;
      const set = sets[AUTHORITY_KEYS];
      expect(set).toBeDefined();
      const path = join(scratch, 'key-sets-without-attestation-key.json');
      writeFileSync(
        path,
        JSON.stringify({ ...sets, [AUTHORITY_KEYS]: { keys: set!.keys.filter((key) => key['kid'] !== kid) } }),
      );
      const run = cli('--key-sets', path, EXAMPLE);
      expect(run.status, run.output).toBe(1);
      expect(run.output).toContain('R20');
    },
    TIMEOUT,
  );
});

describe('verify-record --require-pq-attestation', () => {
  it(
    'also lists the algorithms of each version, which the flag does not judge',
    () => {
      const run = cli(EXAMPLE);
      expect(run.output).toMatch(/version 1 signed with Ed25519/);
      expect(run.output).toMatch(/version 2 signed with Ed25519/);
    },
    TIMEOUT,
  );

  it(
    'exits 1 for a valid record whose attestation is not quantum-resistant',
    () => {
      const run = cli('--require-pq-attestation', EXAMPLE);
      expect(run.status, run.output).toBe(1);
      expect(run.output).toContain('full view: OK');
      expect(run.output).toMatch(/attestation.*Ed25519.*not quantum-resistant/);
    },
    TIMEOUT,
  );

  it(
    'accepts an ML-DSA-65 attestation',
    () => {
      const vector = findValidVector('an ML-DSA-65 attestation', (r) => r.authority_attestation.alg === 'ML-DSA-65');
      const run = cli('--require-pq-attestation', vectorPath(vector.vector.file));
      expect(run.status, run.output).toBe(0);
    },
    TIMEOUT,
  );
});

describe('verify-record --timestamp-trust', () => {
  const ATTESTATION = '/authority_attestation';
  // genTime of the builder's tokens, as VerifiedTimestamp.time has it (milliseconds optional here).
  const TIME = String.raw`2026-10-27T12:00:05(?:\.000)?Z`;
  const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  /** The example with a token by `authority` on its attestation, written to the scratch folder. */
  function recordWithToken(authority: Tsa): string {
    const record = stampRecord(readExample(), new Map([[ATTESTATION, (octets: Buffer) => makeToken(octets, { tsa: authority }).toString('base64')]]));
    const path = join(scratch, `record-${authority.name}.json`);
    writeFileSync(path, JSON.stringify(record, null, 2));
    return path;
  }

  /** A PEM file of the fixture certificates `names`. */
  function pemOf(...names: string[]): string {
    const path = join(scratch, `trust-${names.join('-')}.pem`);
    writeFileSync(path, names.map((name) => fixtureText(`${name}.crt`)).join(''));
    return path;
  }

  /** The `time-stamp at` lines of the output. */
  const stampLines = (output: string) => output.split(/\r?\n/).filter((line) => line.startsWith('time-stamp at '));

  it(
    'reports a verified token with its time, authority and algorithms, and exits 0',
    () => {
      const run = cli('--timestamp-trust', pemOf('rsa-root'), recordWithToken(tsa('rsa-tsa')));
      expect(run.status, run.output).toBe(0);
      expect(run.output).toContain('full view: OK');
      const lines = stampLines(run.output);
      expect(lines, run.output).toHaveLength(1);
      expect(lines[0]).toMatch(new RegExp(`^time-stamp at ${ATTESTATION}: ${TIME} by ${escape(subjectOf('rsa-tsa'))}, signed with RS256, `));
      expect(lines[0]).toContain('certificates signed with RS256');
      expect(run.output).not.toMatch(/not checked: timestamp_token/);
    },
    TIMEOUT,
  );

  it(
    'names the algorithm of the certificate signatures up to the trusted one',
    () => {
      // An ML-DSA-65 TSA whose certificate the ECDSA root signed.
      const run = cli('--timestamp-trust', pemOf('ec-root', 'rsa-root'), recordWithToken(tsa('ec-mldsa-tsa')));
      expect(run.status, run.output).toBe(0);
      const [line] = stampLines(run.output);
      expect(line, run.output).toMatch(new RegExp(`^time-stamp at ${ATTESTATION}: ${TIME} by ${escape(subjectOf('ec-mldsa-tsa'))}, signed with ML-DSA-65, `));
      expect(line).toContain('certificates signed with ES256');
      expect(line).not.toContain('trusted itself');
    },
    TIMEOUT,
  );

  it(
    'says so when the TSA certificate is itself trusted',
    () => {
      const run = cli('--timestamp-trust', pemOf('rsa-tsa'), recordWithToken(tsa('rsa-tsa')));
      expect(run.status, run.output).toBe(0);
      const [line] = stampLines(run.output);
      expect(line, run.output).toMatch(new RegExp(`^time-stamp at ${ATTESTATION}: ${TIME} by ${escape(subjectOf('rsa-tsa'))}, signed with RS256, `));
      expect(line).toContain('its certificate is trusted itself');
      expect(line).not.toContain('certificates signed with');
    },
    TIMEOUT,
  );

  it(
    'lists the token as not checked without the flag, and with a root that does not certify its TSA',
    () => {
      const record = recordWithToken(tsa('rsa-tsa'));
      for (const run of [cli(record), cli('--timestamp-trust', pemOf('ec-root'), record)]) {
        expect(run.status, run.output).toBe(0);
        expect(run.output).toContain('full view: OK');
        expect(run.output).toMatch(/not checked: timestamp_token/);
        expect(stampLines(run.output)).toEqual([]);
      }
    },
    TIMEOUT,
  );

  it(
    'exits 2 for a trust file without a certificate, or one that does not exist',
    () => {
      const record = recordWithToken(tsa('rsa-tsa'));
      const empty = join(scratch, 'trust-empty.pem');
      writeFileSync(empty, '');
      const text = join(scratch, 'trust-text.pem');
      writeFileSync(text, 'no certificate here\n');
      const publicKey = join(scratch, 'trust-public-key.pem');
      writeFileSync(publicKey, createPublicKey(privateKey('rsa-root')).export({ type: 'spki', format: 'pem' }));
      for (const file of [empty, text, publicKey, join(scratch, 'no-such-file.pem')]) {
        const run = cli('--timestamp-trust', file, record);
        expect(run.status, `${file}\n${run.output}`).toBe(2);
      }
    },
    TIMEOUT,
  );
});
