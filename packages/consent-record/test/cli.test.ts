import { spawnSync } from 'node:child_process';
import { createPublicKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { toPublicView } from '../src/index';
import { REPO_ROOT, exampleKey, findCase, findValidVector, isUtf8, readExample, readKeySets } from './helpers';
import { readHistoryIndex, type HistoryCase, type HistoryProof } from './history-helpers';
import { fixtureText, makeToken, privateKey, stampRecord, subjectOf, tsa, type Tsa } from './tsa-helpers';

// The CLI: `<record.json>` checks the full view; `--public` also checks the public view;
// `--key-sets <file>` runs the authority key set checks with key sets keyed by keys_uri;
// `--timestamp-trust <pem>` verifies time-stamp tokens against the certificates of a PEM file;
// `--commitment`, `--history-proof` (once per proof) and `--log` check the record's history.
// Exit codes: 0 no problem, 1 problems, 2 usage or file error. Only `full view: OK`,
// `public view: OK` (a file without `disclosures`) and rule ids are asserted word for word.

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
    'calls a file without disclosures the public view, and checks it once',
    () => {
      const path = join(scratch, 'public-view.json');
      writeFileSync(path, JSON.stringify(toPublicView(readExample())));
      for (const args of [[path], ['--public', path]]) {
        const run = cli(...args);
        expect(run.status, run.output).toBe(0);
        expect(run.output.match(/view: OK/g)).toEqual(['view: OK']);
        expect(run.output).toContain('public view: OK');
      }
    },
    TIMEOUT,
  );

  it(
    'names no view for a file that holds no record',
    () => {
      const path = join(scratch, 'no-record.json');
      for (const text of ['[]', '"text"', 'null', '{"a":']) {
        writeFileSync(path, text);
        const run = cli('--public', path);
        expect(run.status, run.output).toBe(1);
        expect(run.output).toMatch(/^record: \d+ problem/m);
        expect(run.output).not.toContain('view:');
      }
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

describe('verify-record --commitment, --history-proof and --log', () => {
  const history = readHistoryIndex();

  /** The first history vector that expects `expect` and matches, with its files as CLI options. */
  function historyCase(expect: string, matches: (vector: HistoryCase) => boolean): { vector: HistoryCase; args: string[] } {
    const vector = history.cases.find((candidate) => candidate.expect === expect && matches(candidate));
    if (vector === undefined) throw new Error(`no such history vector expects ${expect}`);
    const args = ['--key-sets', KEY_SETS, vectorPath(vector.record)];
    for (const file of vector.proofs ?? []) args.push('--history-proof', vectorPath(file));
    if (vector.log !== undefined) args.push('--log', vectorPath(vector.log));
    if (vector.commitment !== undefined) {
      const path = join(scratch, `commitment-${vector.id}.json`);
      writeFileSync(path, JSON.stringify(vector.commitment));
      args.push('--commitment', path);
    }
    return { vector, args };
  }

  /** Lines that say that a piece of history evidence was not checked. */
  const evidenceNotChecked = (output: string) => output.split(/\r?\n/).filter((line) => /not checked/i.test(line) && /\/(proofs|commitment)/.test(line));

  it(
    'verifies a commitment and several proofs against a log, and exits 0',
    () => {
      const { args, vector } = historyCase('valid', (candidate) => candidate.commitment !== undefined && (candidate.proofs?.length ?? 0) > 1);
      const run = cli(...args);
      expect(run.status, run.output).toBe(0);
      expect(run.output).toContain('full view: OK');
      expect(evidenceNotChecked(run.output)).toEqual([]);
      // Every proof given is reported: the output names the as_of of each checkpoint.
      for (const file of vector.proofs!) {
        const proof = JSON.parse(readFileSync(join(REPO_ROOT, vectorPath(file)), 'utf8')) as HistoryProof;
        expect(run.output).toContain(proof.signed_checkpoint.checkpoint.as_of);
      }
    },
    TIMEOUT,
  );

  it(
    'finds the entries of each authority in one log file',
    () => {
      const { args } = historyCase('valid', (candidate) => /handed over/.test(candidate.description));
      const run = cli(...args);
      expect(run.status, run.output).toBe(0);
      expect(evidenceNotChecked(run.output)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    'exits 1 and names the rule for a commitment and for proofs with a problem',
    () => {
      for (const rule of ['H1', 'H2', 'H4', 'H7']) {
        const { args } = historyCase(rule, (candidate) => candidate.log !== undefined || rule === 'H1');
        const run = cli(...args);
        expect(run.status, run.output).toBe(1);
        expect(run.output).toMatch(new RegExp(`\\b${rule}\\b`));
        // The record itself has no problem.
        expect(run.output).toContain('full view: OK');
      }
    },
    TIMEOUT,
  );

  it(
    'keeps the text of an entry as it is: in another form it does not count',
    () => {
      const inOtherForms = historyCase('H7', (candidate) => /not its RFC 8785 form/.test(candidate.description));
      const refused = cli(...inOtherForms.args);
      expect(refused.status, refused.output).toBe(1);
      expect(refused.output).toMatch(/\bH7\b/);
      const then = cli(...historyCase('valid', (candidate) => candidate.log === 'history/logs/other-forms-then-right-form.json').args);
      expect(then.status, then.output).toBe(0);
      expect(evidenceNotChecked(then.output)).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    'does not take a log whose entries are objects for one that it has read',
    () => {
      const { args, vector } = historyCase('valid', (candidate) => candidate.proofs?.length === 1 && candidate.log === 'history/logs/authority.json');
      const path = join(scratch, 'log-of-objects.json');
      const entries = JSON.parse(readFileSync(join(REPO_ROOT, vectorPath(vector.log!)), 'utf8')) as { logged_at: string; entry: string }[];
      writeFileSync(path, JSON.stringify(entries.map(({ logged_at, entry }) => ({ logged_at, entry: JSON.parse(entry) as unknown }))));
      const run = cli(...args.map((arg) => (arg === vectorPath(vector.log!) ? path : arg)));
      // Either the file is refused or the proof is left unchecked. It is neither true nor false.
      if (run.status !== 2) {
        expect(run.status, run.output).toBe(0);
        expect(evidenceNotChecked(run.output), run.output).toHaveLength(1);
      }
      expect(run.output).not.toMatch(/\bH\d\b/);
    },
    TIMEOUT,
  );

  it(
    'reads a proof as bytes: text that is not UTF-8 is H0',
    () => {
      const { args } = historyCase('H0', (candidate) => /UTF-8/.test(candidate.description));
      const run = cli(...args);
      expect(run.status, run.output).toBe(1);
      expect(run.output).toMatch(/\bH0\b/);
    },
    TIMEOUT,
  );

  it(
    'says that a proof was not checked without --log, or without --key-sets, and exits 0',
    () => {
      const { args } = historyCase('valid', (candidate) => candidate.proofs?.length === 1 && candidate.log !== undefined);
      const without = (option: string) => {
        const i = args.indexOf(option);
        return [...args.slice(0, i), ...args.slice(i + 2)];
      };
      for (const run of [cli(...without('--log')), cli(...without('--key-sets'))]) {
        expect(run.status, run.output).toBe(0);
        expect(evidenceNotChecked(run.output), run.output).toHaveLength(1);
      }
    },
    TIMEOUT,
  );

  it(
    'exits 2 for an option without its file, and for a file that cannot be read',
    () => {
      for (const option of ['--commitment', '--history-proof', '--log']) {
        for (const args of [
          [EXAMPLE, option],
          [EXAMPLE, option, join(scratch, 'no-such-file.json')],
        ]) {
          const run = cli(...args);
          expect(run.status, `${args.join(' ')}\n${run.output}`).toBe(2);
        }
      }
    },
    TIMEOUT,
  );

  it(
    'exits 2 for a log that is not a JSON array',
    () => {
      for (const [name, text] of [
        ['log-text.json', 'no log'],
        ['log-object.json', '{"logged_at":"2026-10-24T00:01:00Z"}'],
      ] as const) {
        const path = join(scratch, name);
        writeFileSync(path, text);
        const { args, vector } = historyCase('valid', (candidate) => candidate.proofs?.length === 1 && candidate.log !== undefined);
        const run = cli(...args.map((arg) => (arg === vectorPath(vector.log!) ? path : arg)));
        expect(run.status, `${name}\n${run.output}`).toBe(2);
        expect(run.output).toMatch(/is not a JSON array|not valid JSON/);
      }
    },
    TIMEOUT,
  );

  it(
    'checks a proof against every --log, and says in which one it fails',
    () => {
      const [first, second] = ['history/logs/authority.json', 'history/logs/second-log.json'].map(vectorPath) as [string, string];
      const withLogs = (proof: string, ...logs: string[]) =>
        cli('--key-sets', KEY_SETS, EXAMPLE, '--history-proof', vectorPath(`history/proofs/${proof}.json`), ...logs.flatMap((log) => ['--log', log]));

      const both = withLogs('checkpoint-2', first, second);
      expect(both.status, both.output).toBe(0);
      expect(evidenceNotChecked(both.output)).toEqual([]);
      for (const log of [first, second]) expect(both.output).toContain(`counts in ${log}`);
      expect(both.output).toMatch(/the one before it as of 2026-09-20T00:00:00Z\), first logged at 2026-10-13T00:01:00Z/);
      expect(both.output).toContain('may use other logs');
      // That is so with one log too.
      const one = withLogs('checkpoint-2', first);
      expect(one.output).toContain('in the log since 2026-10-13T00:01:00Z');
      expect(one.output).toContain('may use other logs');
      expect(withLogs('checkpoint-1', first, second).output).toContain('(the first in the logs)');

      // The second log holds another version of checkpoint 4.
      expect(withLogs('checkpoint-4', first).status).toBe(0);
      for (const logs of [[first, second], [second, first]]) {
        const split = withLogs('checkpoint-4', ...logs);
        expect(split.status, split.output).toBe(1);
        expect(split.output).toMatch(/H7 .*second-log\.json/);
        expect(split.output).not.toMatch(/H7 .*authority\.json/);
      }
    },
    TIMEOUT,
  );

  it(
    'names a --log that it could not check the proof against, and exits 0',
    () => {
      const log = vectorPath('history/logs/authority.json');
      const path = join(scratch, 'log-backwards.json');
      writeFileSync(path, JSON.stringify((JSON.parse(readFileSync(join(REPO_ROOT, log), 'utf8')) as unknown[]).reverse()));
      const run = cli('--key-sets', KEY_SETS, EXAMPLE, '--history-proof', vectorPath('history/proofs/checkpoint-4.json'), '--log', path, '--log', log);
      expect(run.status, run.output).toBe(0);
      expect(evidenceNotChecked(run.output)).toEqual([expect.stringContaining(path)]);
      expect(run.output).toContain(`counts in ${log}`);

      // It is named as well when the proof fails in another.
      const failed = cli('--key-sets', KEY_SETS, EXAMPLE, '--history-proof', vectorPath('history/proofs/checkpoint-4.json'), '--log', path, '--log', vectorPath('history/logs/second-log.json'));
      expect(failed.status, failed.output).toBe(1);
      expect(evidenceNotChecked(failed.output)).toEqual([expect.stringContaining(path)]);
    },
    TIMEOUT,
  );

  it(
    'exits 2 for an option that is given twice, and for --log without a proof',
    () => {
      const { args } = historyCase('valid', (candidate) => candidate.commitment !== undefined && candidate.log !== undefined);
      for (const option of ['--commitment', '--log', '--key-sets']) {
        const run = cli(...args, option, args[args.indexOf(option) + 1]!);
        expect(run.status, `${option}\n${run.output}`).toBe(2);
        expect(run.output).toContain(`${option} is given twice`);
      }
      const same = cli(...args, '--log', `./${args[args.indexOf('--log') + 1]!}`);
      expect(same.status, same.output).toBe(2);
      const log = args[args.indexOf('--log') + 1]!;
      const run = cli('--log', log, EXAMPLE);
      expect(run.status, run.output).toBe(2);
      expect(run.output).toContain('--history-proof');
    },
    TIMEOUT,
  );
});
