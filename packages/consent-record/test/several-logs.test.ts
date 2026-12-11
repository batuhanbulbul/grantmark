import { describe, expect, it, vi } from 'vitest';
import { LIMITS, verifyHistory } from '../src/index';
import type { AuthorityLogs, CheckpointLog, HistoryEvidence, HistoryResolvers, HistoryResult, LogEntry, VerifiedHistoryProof } from '../src/index';
import { readExample, type ConsentRecord } from './helpers';
import {
  AUTHORITY,
  SUCCESSOR,
  describeResult,
  keySetsWithKey,
  listing,
  logResolver,
  logged,
  makeCheckpoint,
  newKey,
  plus,
  readHistoryIndex,
  readLogFile,
  readVectorBytes,
  readVectorRecord,
  resolversFor,
  signCheckpoint,
  withoutWithdrawal,
  type Made,
} from './history-helpers';

// spec/history.md, "Several logs", through `HistoryResolvers.logs`.

const example = readExample();
const AS_OF = ['2026-09-20T00:00:00Z', '2026-10-13T00:00:00Z', '2026-10-20T00:00:00Z', '2026-10-24T00:00:00Z'] as const;
const checkpoints = AS_OF.map((asOf, i) => makeCheckpoint(example, i + 1, asOf)) as [Made, Made, Made, Made];
const entries = checkpoints.map((made) => made.entry);
const latest = checkpoints[3];
const evidence = { proofs: [latest.proof] };

/** A log that the consumer trusts and reads, with `held`; `more` changes it. */
const aLog = (name: string, held: readonly LogEntry[] = entries, more: Partial<CheckpointLog> = {}): CheckpointLog => ({
  name,
  trusted: true,
  checkpoints: logResolver(held),
  ...more,
});

/** The example's proofs against the given logs, which are all the authority names unless `complete` is false. */
const check = (logs: readonly CheckpointLog[], { complete = true, given = evidence as HistoryEvidence, record = example as ConsentRecord, ...more } = {}) =>
  verifyHistory(record, given, { ...resolversFor(record), logs: async () => ({ complete, logs }), ...more });

function verified(result: HistoryResult): VerifiedHistoryProof & { logs: NonNullable<VerifiedHistoryProof['logs']> } {
  const about = describeResult(result);
  expect(result.problems, about).toEqual([]);
  expect(result.valid, about).toBe(true);
  expect(result.proofs, about).toHaveLength(1);
  const [proof] = result.proofs;
  expect(proof!.logs).toBeDefined();
  expect(result.unchecked, about).toEqual(proof!.logs!.notChecked.map(missing));
  expect(result.complete, about).toBe(result.unchecked.length === 0 && !proof!.logs!.mayBeOthers);
  return proof as ReturnType<typeof verified>;
}

/** How `HistoryResult.unchecked` speaks of a log that was not checked. */
const missing = ({ name, reason }: { name: string; reason: string }) => ({ at: '/proofs/0', reason: `${reason}; the log is ${name}`, log: name });

/** Why the one proof was left unchecked: neither confirmed nor called false. */
function unchecked(result: HistoryResult): string {
  const about = describeResult(result);
  expect(result.problems, about).toEqual([]);
  expect(result.proofs, about).toEqual([]);
  expect(result.unchecked.length, about).toBeGreaterThan(0);
  for (const u of result.unchecked) expect(u.at, about).toBe('/proofs/0');
  expect(result.complete).toBe(false);
  return result.unchecked.map((u) => u.reason).join('\n');
}

/** The names of the logs in which the one proof failed H7; it failed nothing else. */
function failedIn(result: HistoryResult): (string | undefined)[] {
  const about = describeResult(result);
  expect(result.problems.length, about).toBeGreaterThan(0);
  for (const problem of result.problems) expect(problem.rule, about).toBe('H7');
  expect(result.valid).toBe(false);
  expect(result.complete).toBe(false);
  expect(result.proofs, about).toEqual([]);
  return result.problems.map((problem) => problem.log);
}

describe('the four outcomes of a checkpoint with several logs', () => {
  const STATES = { counts: entries, lacks: entries.slice(0, 3), unread: undefined } as const;
  type State = keyof typeof STATES;
  interface Kind {
    readonly state: State;
    readonly trusted: boolean;
    readonly inSpan: boolean;
  }
  const kinds: Kind[] = (Object.keys(STATES) as State[]).flatMap((state) =>
    [true, false].flatMap((trusted) => [true, false].map((inSpan) => ({ state, trusted, inSpan }))),
  );

  /** The text of the specification: "the first of these that applies decides". */
  function expected(logs: readonly Kind[], complete: boolean): 'H7' | 'unchecked' | 'missing' | 'verified' {
    const own = logs.filter((log) => log.inSpan);
    if (own.length === 0) return complete ? 'H7' : 'unchecked';
    if (own.some((log) => log.state === 'lacks')) return 'H7';
    if (!own.some((log) => log.trusted && log.state !== 'unread')) return 'unchecked';
    return own.some((log) => log.state === 'unread') ? 'missing' : 'verified';
  }

  it.each([true, false])('come out as the text says for every pair of logs (complete: %s)', { timeout: 120_000 }, async (complete) => {
    const seen = new Set<string>();
    for (const one of kinds) {
      for (const two of kinds) {
        const pair = [one, two];
        const logs = pair.map(({ state, trusted, inSpan }, i) => {
          const held = STATES[state];
          // The span of a log that is none of the checkpoint's ends before it.
          return { name: `log-${i}`, trusted, ...(inSpan ? {} : { to: AS_OF[2] }), checkpoints: async () => held };
        });
        const result = await check(logs, { complete });
        const about = `${JSON.stringify(pair)}\n${describeResult(result)}`;
        const outcome = expected(pair, complete);
        seen.add(outcome);
        const names = (which: (kind: Kind) => boolean) => pair.flatMap((kind, i) => (kind.inSpan && which(kind) ? [`log-${i}`] : []));
        expect(result.problems.map((p) => p.rule), about).toEqual(outcome === 'H7' ? expect.arrayContaining(['H7']) : []);
        const unread = names((kind) => kind.state === 'unread').map((name) => missing({ name, reason: 'the log is not available' }));
        const first = outcome === 'unchecked' ? [{ at: '/proofs/0', reason: expect.stringMatching(/^no(ne| log) of /) as string }] : [];
        expect(result.unchecked, about).toEqual([...first, ...unread]);
        expect(result.proofs, about).toHaveLength(outcome === 'missing' || outcome === 'verified' ? 1 : 0);
        expect(result.complete, about).toBe(outcome === 'verified' && complete);
        if (outcome === 'H7' && names(() => true).length > 0) expect(result.problems.map((p) => p.log), about).toEqual(names((kind) => kind.state === 'lacks'));
        const shown = result.proofs[0]?.logs;
        if (shown !== undefined) {
          expect(shown.checked.map((log) => log.name), about).toEqual(names((kind) => kind.state === 'counts'));
          expect(shown.notChecked.map((log) => log.name), about).toEqual(names((kind) => kind.state === 'unread'));
          expect(shown.mayBeOthers).toBe(!complete);
        }
      }
    }
    expect([...seen].sort()).toEqual(['H7', 'missing', 'unchecked', 'verified']);
  });

  it('verifies a proof whose checkpoint counts in all its logs, and then the result is complete', async () => {
    const result = await check([aLog('a'), aLog('b')]);
    expect(result.complete, describeResult(result)).toBe(true);
    const about = { trusted: true, previousAsOf: AS_OF[2], loggedAt: latest.entry.loggedAt, alg: 'Ed25519', quantumResistant: false, conflictingEntries: 0, unrecognizedEntries: 0 };
    expect(verified(result).logs).toEqual({ checked: [{ name: 'a', ...about }, { name: 'b', ...about }], notChecked: [], mayBeOthers: false });
  });

  it('says that there may be other logs when the list is not known to be complete', async () => {
    const result = await check([aLog('a'), aLog('b')], { complete: false });
    expect(verified(result).logs.mayBeOthers).toBe(true);
    expect(result.complete).toBe(false);
  });

  it.each<[string, Partial<CheckpointLog>, RegExp]>([
    ['is not consulted', { checkpoints: undefined } as unknown as Partial<CheckpointLog>, /not consulted/],
    ['cannot be read', { checkpoints: async () => undefined }, /not available/],
    ['throws', { checkpoints: () => Promise.reject(new Error('gone for good')) }, /gone for good/],
    ['throws at once', { checkpoints: () => { throw new Error('gone for good'); } }, /gone for good/],
    ['has times that decrease', { checkpoints: listing([...entries].reverse()) }, /order/],
    ['has no times', { checkpoints: listing(entries.map(({ entry }) => ({ entry }) as LogEntry)) }, /time/],
  ])('names a log that %s, and verifies the proof against the other', async (_, more, reason) => {
    const result = await check([aLog('a', entries, more), aLog('b')]);
    expect(verified(result).logs).toMatchObject({ checked: [{ name: 'b' }], notChecked: [{ name: 'a', trusted: true, reason: expect.stringMatching(reason) }] });
    expect(result.complete).toBe(false);
    // When it is the only one that the consumer trusts, nothing is shown.
    expect(unchecked(await check([aLog('a', entries, more), aLog('b', entries, { trusted: false })]))).toMatch(/^no log .* trusted was checked\n.*; the log is a$/);
    // When the proof fails in the other, the result still says that this one is missing.
    const failed = await check([aLog('a', entries, more), aLog('b', [])]);
    expect(failedIn(failed)).toEqual(['b']);
    expect(failed.unchecked).toEqual([{ at: '/proofs/0', reason: expect.stringMatching(reason), log: 'a' }]);
  });

  it('says in which log the proof fails, why, and whether the consumer trusts the log, however long its name is', async () => {
    const other = makeCheckpoint(example, 9, AS_OF[3]).entry;
    for (const name of ['b', 'b'.repeat(2 * LIMITS.problemChars)]) {
      for (const trusted of [true, false]) {
        const lacks = await check([aLog('a'), aLog(name, [], { trusted })]);
        expect(failedIn(lacks)).toEqual([name]);
        const who = trusted ? 'a log that is trusted' : 'a log that is not trusted';
        expect(lacks.problems[0]).toMatchObject({ at: '/proofs/0/signed_checkpoint', message: expect.stringContaining(`${who} does not hold this checkpoint`) });
        const late = await check([aLog('a'), aLog(name, [other, latest.entry], { trusted })]);
        expect(failedIn(late)).toEqual([name]);
        expect(late.problems[0]!.message).toContain(`${who} has an entry for this checkpoint that does not count: an entry added before it is as of ${AS_OF[3]}`);
        expect(late.problems[0]!.message.length).toBeLessThanOrEqual(LIMITS.problemChars + 3);
      }
    }
  });

  it('says why a log was not checked, however long its name is', async () => {
    const name = 'a'.repeat(2 * LIMITS.problemChars);
    const result = await check([aLog(name, [], { checkpoints: async () => undefined }), aLog('b', [])]);
    expect(failedIn(result)).toEqual(['b']);
    expect(result.unchecked).toEqual([{ at: '/proofs/0', reason: expect.stringMatching(/^the log is not available; the log is a+\.\.\.$/), log: name }]);
  });

  it('names every log in which the proof fails, as many as there can be', async () => {
    const logs = Array.from({ length: LIMITS.logs }, (_, i) => aLog(`log-${i}`, [], { trusted: i === LIMITS.logs - 1 }));
    expect(failedIn(await check(logs))).toEqual(logs.map((log) => log.name));
  });
});

describe('an authority that gives two logs another version of a checkpoint', () => {
  const cases = readHistoryIndex().cases.filter((vector) => ['088', '089', '090', '091'].includes(vector.id));

  it.each([['088', 'second'], ['090', 'first']])('the proof of vector %s, valid in one log, fails in the %s', async (id, where) => {
    const vector = cases.find((candidate) => candidate.id === id)!;
    const logs = ['authority', 'second-log'].map((name, i) =>
      aLog(['first', 'second'][i]!, readLogFile(`history/logs/${name}.json`).map(({ entry, logged_at: loggedAt }) => ({ entry, loggedAt: loggedAt! }))),
    );
    const record = readVectorRecord(vector.record);
    const given = { proofs: vector.proofs!.map(readVectorBytes) };
    for (const order of [logs, [...logs].reverse()]) expect(failedIn(await check(order, { record, given }))).toEqual([where]);
    // The log that is left alone gives no sign of it.
    verified(await check(logs.filter((log) => log.name !== where), { record, given }));
  });

  it('neither version passes while both logs are read, whichever the consumer trusts', async () => {
    const forged = withoutWithdrawal(example);
    const rewritten = makeCheckpoint(forged, 4, AS_OF[3]);
    for (const trusted of [[true, false], [false, true], [true, true]]) {
      const logs = [aLog('a', entries, { trusted: trusted[0]! }), aLog('b', [...entries.slice(0, 3), rewritten.entry], { trusted: trusted[1]! })];
      expect(failedIn(await check(logs))).toEqual(['b']);
      expect(failedIn(await check(logs, { record: forged, given: { proofs: [rewritten.proof] } }))).toEqual(['a']);
    }
  });
});

describe('the span of a log', () => {
  it('holds its first and its last instant, and nothing a millisecond outside', async () => {
    const at = AS_OF[3];
    const lacking = (more: Partial<CheckpointLog>) => check([aLog('a'), aLog('b', [], more)]);
    for (const span of [{ from: at }, { to: at }, { from: at, to: at }, { from: AS_OF[0], to: plus(at, 1) }, {}]) {
      expect(failedIn(await lacking(span)), JSON.stringify(span)).toEqual(['b']);
    }
    for (const span of [{ from: plus(at, 1) }, { to: plus(at, -1) }]) {
      const result = await lacking(span);
      expect(verified(result).logs.checked.map((log) => log.name), JSON.stringify(span)).toEqual(['a']);
      expect(result.complete).toBe(true);
    }
  });

  it('decides which logs are read at all', async () => {
    const read = vi.fn(listing([]));
    verified(await check([aLog('a'), aLog('b', [], { to: AS_OF[2], checkpoints: read })]));
    expect(read).not.toHaveBeenCalled();
  });

  it('leaves a checkpoint in no span without a log: H7 when the list is complete, unchecked when it is not', async () => {
    for (const logs of [[], [aLog('a', entries, { to: AS_OF[2] })], [aLog('a', entries, { from: plus(AS_OF[3], 1) })]]) {
      const result = await check(logs);
      expect(failedIn(result)).toEqual([undefined]);
      expect(result.problems[0]!.at).toBe('/proofs/0/signed_checkpoint/checkpoint/as_of');
      expect(unchecked(await check(logs, { complete: false }))).toMatch(/may be others/);
    }
  });

  it('is that of each proof on its own', async () => {
    const proofs = checkpoints.map((made) => made.proof);
    const logs = [aLog('old', entries.slice(0, 2), { to: AS_OF[1] }), aLog('new', entries.slice(2), { from: AS_OF[2] })];
    const result = await check(logs, { given: { proofs } });
    expect(result.complete, describeResult(result)).toBe(true);
    expect(result.proofs.map((proof) => proof.logs!.checked.map((log) => log.name))).toEqual([['old'], ['old'], ['new'], ['new']]);
  });
});

describe('what a verified proof says of its logs together', () => {
  it('previousAsOf: the latest that any of them gives, also one that the consumer does not trust', async () => {
    const between = plus(AS_OF[2], 3_600_000);
    const hidden = makeCheckpoint(example, 5, between).entry;
    const more = [...entries.slice(0, 3), hidden, ...entries.slice(3)];
    for (const trusted of [true, false]) {
      const proof = verified(await check([aLog('a'), aLog('b', more, { trusted })]));
      expect(proof.previousAsOf).toBe(between);
      expect(proof.logs.checked.map((log) => log.previousAsOf)).toEqual([AS_OF[2], between]);
    }
  });

  it('previousAsOf: compared as instants, not as text', async () => {
    const [early, late] = ['2026-10-21T00:00:00Z', '2026-10-21T00:00:00.001Z'];
    const logs = [early, late].map((asOf, i) => aLog(`log-${i}`, [makeCheckpoint(example, 9, asOf).entry, latest.entry]));
    for (const order of [logs, [...logs].reverse()]) expect(verified(await check(order)).previousAsOf).toBe(late);
  });

  it('previousAsOf: the end of a log that ended, so that the first checkpoint in a new log is not taken for the first of all', async () => {
    const fresh = aLog('new', [latest.entry], { from: AS_OF[3] });
    expect(verified(await check([fresh])).previousAsOf).toBeUndefined();
    const old = aLog('old', [], { to: AS_OF[2], checkpoints: async () => undefined });
    const proof = verified(await check([old, fresh]));
    expect(proof.previousAsOf).toBe(AS_OF[2]);
    expect(proof.logs.checked[0]).not.toHaveProperty('previousAsOf');
    // A log that began later says nothing about what came before.
    expect(verified(await check([fresh, aLog('later', [], { from: plus(AS_OF[3], 1), to: plus(AS_OF[3], 2) })])).previousAsOf).toBeUndefined();
  });

  it('previousAsOf: the end of a log that ended, whether the consumer trusts it or not, and not that of a log that ends here', async () => {
    const fresh = aLog('new', [latest.entry], { from: AS_OF[3] });
    for (const trusted of [true, false]) {
      expect(verified(await check([aLog('old', [], { to: AS_OF[2], trusted }), fresh])).previousAsOf).toBe(AS_OF[2]);
    }
    expect(verified(await check([fresh, aLog('last', [latest.entry], { to: AS_OF[3] })])).previousAsOf).toBeUndefined();
    expect(verified(await check([fresh, aLog('last', entries, { to: AS_OF[3] })])).previousAsOf).toBe(AS_OF[2]);
  });

  it('previousAsOf: not that of an entry before the span of its log', async () => {
    const proof = verified(await check([aLog('a', entries, { from: plus(AS_OF[2], 1) })]));
    expect(proof.previousAsOf).toBeUndefined();
    expect(proof.logs.checked[0]!.previousAsOf).toBe(AS_OF[2]);
    expect(verified(await check([aLog('a', entries, { from: AS_OF[2] })])).previousAsOf).toBe(AS_OF[2]);
  });

  it('loggedAt and alg: from the earliest entry in a log that the consumer trusts', async () => {
    const key = newKey('ML-DSA-65');
    const at = (loggedAt: string, signed = latest.signed) => [...entries.slice(0, 3), logged(signed, loggedAt)];
    const [first, second, third] = [plus(AS_OF[3], 1_000), plus(AS_OF[3], 2_000), plus(AS_OF[3], 3_000)];
    const logs = [
      aLog('late', at(third)),
      aLog('early', at(second, signCheckpoint(latest.signed.checkpoint, { key }))),
      aLog('untrusted', at(first), { trusted: false }),
    ];
    const { keySet } = resolversFor(example, undefined, keySetsWithKey(key.jwk)) as Required<HistoryResolvers>;
    const proof = verified(await check(logs, { keySet } as object));
    expect(proof).toMatchObject({ loggedAt: second, alg: 'ML-DSA-65', quantumResistant: true });
    expect(proof.logs.checked.map(({ loggedAt, alg }) => [loggedAt, alg])).toEqual([[third, 'Ed25519'], [second, 'ML-DSA-65'], [first, 'Ed25519']]);
  });

  it('loggedAt: compared as instants, not as text, and the first log for equal ones', async () => {
    const [early, late] = [plus(AS_OF[3], 60_000), plus(AS_OF[3], 60_001)];
    expect(late < early).toBe(true);
    const logs = [late, early].map((loggedAt, i) => aLog(`log-${i}`, [logged(latest.signed, loggedAt)]));
    for (const order of [logs, [...logs].reverse()]) expect(verified(await check(order)).loggedAt).toBe(early);
  });

  it('alg: of one entry only, so that a cut-off has to look at each log', async () => {
    const key = newKey('ML-DSA-65');
    const cutOff = plus(AS_OF[3], 2_000);
    const held = [
      logged(signCheckpoint(latest.signed.checkpoint, { key }), plus(AS_OF[3], 1_000)),
      logged(latest.signed, plus(AS_OF[3], 5_000)),
    ];
    const { keySet } = resolversFor(example, undefined, keySetsWithKey(key.jwk)) as Required<HistoryResolvers>;
    const proof = verified(await check(held.map((entry, i) => aLog(`log-${i}`, [entry])), { keySet } as object));
    expect(proof.alg).toBe('ML-DSA-65');
    expect(proof.logs.checked.filter((log) => log.alg === 'Ed25519' && Date.parse(log.loggedAt) > Date.parse(cutOff)).map((log) => log.name)).toEqual(['log-1']);
    // A resolver that applies the cut-off, as documented, leaves the late entry out.
    const cut = held.map((entry, i) => aLog(`log-${i}`, i === 0 ? [entry] : []));
    expect(failedIn(await check(cut, { keySet } as object))).toEqual(['log-1']);
  });

  it('entries that do not count: those of all the checked logs', async () => {
    const conflict = logged(makeCheckpoint(example, 8, AS_OF[1]).signed, latest.entry.loggedAt);
    const junk = { entry: '{}', loggedAt: latest.entry.loggedAt };
    const proof = verified(await check([aLog('a', [...entries, conflict]), aLog('b', [], { trusted: false, checkpoints: listing([...entries, conflict, junk]) })]));
    expect(proof).toMatchObject({ conflictingEntries: 2, unrecognizedEntries: 1 });
    expect(proof.logs.checked.map((log) => [log.conflictingEntries, log.unrecognizedEntries])).toEqual([[1, 0], [1, 1]]);
  });

  it('says nothing about logs when `checkpoints` gave the one', async () => {
    const result = await verifyHistory(example, evidence, resolversFor(example, entries));
    expect(result.complete).toBe(true);
    expect(result.proofs[0]).not.toHaveProperty('logs');
    const failed = await verifyHistory(example, evidence, resolversFor(example, []));
    expect(failed.problems[0]).not.toHaveProperty('log');
    expect(failed.problems[0]!.message).toMatch(/^the log does not hold/);
    const none = await verifyHistory(example, evidence, { ...resolversFor(example), checkpoints: async () => undefined });
    expect(none.unchecked).toEqual([{ at: '/proofs/0', reason: 'the log is not available' }]);
    const long = await verifyHistory(example, evidence, { ...resolversFor(example, entries), maxLogEntries: 3 });
    expect(long.unchecked).toEqual([{ at: '/proofs/0', reason: 'the logs hold more than 3 entries' }]);
  });
});

describe('what the consumer gives as the logs of an authority', () => {
  const good = aLog('a');

  it.each<[string, unknown]>([
    ['no list of logs', { complete: true }],
    ['a list alone', [good]],
    ['null', null],
    ['a list that does not say whether it is complete', { logs: [good] }],
    ['a log that is none', { complete: true, logs: [good, undefined] }],
    ['a log without a name', { complete: true, logs: [good, { ...good, name: undefined }] }],
    ['a log with an empty name', { complete: true, logs: [good, { ...good, name: '' }] }],
    ['two logs of one name', { complete: true, logs: [good, { ...good, checkpoints: listing([]) }] }],
    ['a log that does not say whether it is trusted', { complete: true, logs: [good, { name: 'b', checkpoints: good.checkpoints }] }],
    ['a log trusted by a string', { complete: true, logs: [{ ...good, trusted: 'false' }] }],
    ['entries in place of a function', { complete: true, logs: [good, { name: 'b', trusted: true, checkpoints: entries }] }],
    ['a span that is no instant', { complete: true, logs: [good, { ...good, name: 'b', to: '2026-10-20' }] }],
    ['a span in another type', { complete: true, logs: [good, { ...good, name: 'b', from: new Date(0) }] }],
    ['a null end of a span', { complete: true, logs: [good, { ...good, name: 'b', to: null }] }],
    ['a span that ends before it begins', { complete: true, logs: [good, { ...good, name: 'b', from: AS_OF[2], to: AS_OF[1] }] }],
    ['more logs than are read', { complete: true, logs: Array.from({ length: LIMITS.logs + 1 }, (_, i) => ({ ...good, name: `log-${i}` })) }],
    ['a getter that throws', { complete: true, get logs() { throw new Error('no'); } }],
    ['nothing', undefined],
  ])('%s leaves the proof unchecked', async (_, answer) => {
    expect(unchecked(await verifyHistory(example, evidence, { ...resolversFor(example), logs: async () => answer as AuthorityLogs })).length).toBeGreaterThan(0);
  });

  it('says that the logs are not known when the answer is `undefined`', async () => {
    expect(unchecked(await verifyHistory(example, evidence, { ...resolversFor(example), logs: async () => undefined }))).toBe("the authority's logs are not known");
  });

  it('leaves the proof unchecked when the resolver throws, and when `checkpoints` is given too', async () => {
    const base = resolversFor(example);
    expect(unchecked(await verifyHistory(example, evidence, { ...base, logs: () => Promise.reject(new Error('no policy')) }))).toMatch(/no policy/);
    expect(unchecked(await check([good], { checkpoints: logResolver(entries) } as object))).toMatch(/both/);
  });

  it('reads as many logs as LIMITS.logs', async () => {
    const proof = verified(await check(Array.from({ length: LIMITS.logs }, (_, i) => aLog(`log-${i}`))));
    expect(proof.logs.checked).toHaveLength(LIMITS.logs);
  });

  it('may name LIMITS.logs for all authorities together; beyond it a proof is left unchecked, never checked against fewer logs', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const made: Record<string, Made> = {
      [AUTHORITY]: makeCheckpoint(record, 4, AS_OF[3]),
      [SUCCESSOR]: makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR }),
    };
    const given = { proofs: [made[AUTHORITY]!.proof, made[SUCCESSOR]!.proof] };
    const holding = (id: string, count: number) => Array.from({ length: count }, (_, i) => aLog(`log-${i}`, [made[id]!.entry]));
    const run = (count: number) => {
      // The proof of the successor fails in its third log.
      const lists: Record<string, CheckpointLog[]> = {
        [AUTHORITY]: holding(AUTHORITY, LIMITS.logs - 2),
        [SUCCESSOR]: [...holding(SUCCESSOR, 2), aLog('third', [])].slice(0, count),
      };
      return verifyHistory(record, given, { ...resolversFor(record), logs: async (id) => ({ complete: true, logs: lists[id]! }) });
    };
    expect((await run(2)).complete).toBe(true);
    const beyond = await run(3);
    expect(beyond.problems, describeResult(beyond)).toEqual([]);
    expect(beyond.proofs.map((proof) => proof.at)).toEqual(['/proofs/0']);
    expect(beyond.unchecked).toEqual([{ at: '/proofs/1', reason: expect.stringContaining(`more than ${LIMITS.logs} logs`) }]);
  });

  it('is asked for once per authority, and each log is read once, whatever the number of proofs', async () => {
    const read = [vi.fn(logResolver(entries)), vi.fn(logResolver(entries))];
    const logs = vi.fn(async () => ({ complete: true, logs: read.map((checkpoints, i) => aLog(`log-${i}`, [], { checkpoints })) }));
    const result = await verifyHistory(example, { proofs: checkpoints.map((made) => made.proof) }, { ...resolversFor(example), logs });
    expect(result.proofs).toHaveLength(4);
    expect(logs.mock.calls).toEqual([[AUTHORITY]]);
    for (const one of read) expect(one.mock.calls).toEqual([[AUTHORITY]]);
  });

  it('is asked for only when nothing else is wrong with the proof', async () => {
    const logs = vi.fn(async () => ({ complete: true, logs: [good] }));
    const wrong = structuredClone(latest.proof);
    wrong.path.pop();
    await verifyHistory(example, { proofs: [wrong] }, { ...resolversFor(example), logs });
    expect(logs).not.toHaveBeenCalled();
  });

  it('calls the methods of class instances on the instances', async () => {
    class Log {
      readonly trusted = true;
      constructor(readonly name: string, private readonly held: readonly LogEntry[]) {}
      async checkpoints() {
        return this.held;
      }
    }
    class Consumer {
      private readonly policy = { complete: true, logs: [new Log('a', entries), new Log('b', entries)] };
      readonly keySet = resolversFor(example).keySet!;
      readonly did = resolversFor(example).did!;
      async logs() {
        return this.policy;
      }
    }
    expect(verified(await verifyHistory(example, evidence, new Consumer())).logs.checked).toHaveLength(2);
  });

  it('may change once the resolver has given it', async () => {
    const list = [aLog('a'), aLog('b', entries.slice(0, 3))];
    const changing = aLog('a', [], {
      checkpoints: async () => {
        // Called while the first log is read: without a copy, the second would now be gone.
        list.length = 0;
        return entries;
      },
    });
    list[0] = changing;
    expect(failedIn(await check(list))).toEqual(['b']);
  });

  it('can differ from authority to authority', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const after = makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR });
    const before = makeCheckpoint(record, 4, AS_OF[3]);
    const proofs = [before.proof, after.proof];
    const logs = async (id: string) => ({ complete: true, logs: id === AUTHORITY ? [aLog('one', [before.entry]), aLog('two', [before.entry])] : [aLog('one', [after.entry])] });
    const result = await verifyHistory(record, { proofs }, { ...resolversFor(record), logs });
    expect(result.complete, describeResult(result)).toBe(true);
    expect(result.proofs.map((proof) => proof.logs!.checked.map((log) => log.name))).toEqual([['one', 'two'], ['one']]);
  });
});

describe('the number of log entries that are read', () => {
  const filler = (count: number): LogEntry[] => Array.from({ length: count }, () => ({ entry: '', loggedAt: AS_OF[0] }));
  /** A log with as many entries as are read, less `room`. */
  const full = (held: readonly LogEntry[], room = 0) => ({ checkpoints: listing([...filler(LIMITS.logEntries - held.length - room), ...held]) });

  it('is one for each log: a log beyond it is not checked, and takes nothing from the others', async () => {
    expect(verified(await check([aLog('a'), aLog('b')], { maxLogEntries: 4 } as object)).logs.notChecked).toEqual([]);
    const longer = [...filler(1), ...entries];
    const proof = verified(await check([aLog('a', [], { checkpoints: listing(longer) }), aLog('b')], { maxLogEntries: 4 } as object));
    expect(proof.logs).toMatchObject({ checked: [{ name: 'b' }], notChecked: [{ name: 'a', reason: 'the log holds more than 4 entries' }] });
  });

  it('attack: a full log that nobody trusts does not keep the next proof from a trusted log in which it fails', async () => {
    // With one limit for all the logs, the four entries of the first would leave room for these, and these for none.
    const strangers = aLog('strangers', [], { trusted: false, to: AS_OF[1], ...full(entries.slice(0, 2), entries.length) });
    const logs = [aLog('a'), strangers, aLog('b', entries.slice(0, 3), { from: AS_OF[2] })];
    const proofs = [checkpoints[1].proof, latest.proof];
    for (const given of [{ proofs }, { proofs: [...proofs].reverse() }]) {
      const result = await check(logs, { given });
      expect(result.problems, describeResult(result)).toEqual([expect.objectContaining({ rule: 'H7', log: 'b' })]);
      expect(result.unchecked).toEqual([]);
      expect(result.proofs.map((proof) => proof.number)).toEqual([2]);
    }
  });

  it('attack: nor does the log of an earlier authority keep the proof of its successor from being checked', async () => {
    const record = readVectorRecord('cases/094-authority-hands-the-record-to-its-successor.json');
    const before = makeCheckpoint(record, 4, AS_OF[3]);
    const after = makeCheckpoint(record, 1, '2026-10-26T00:00:00Z', { authorityId: SUCCESSOR });
    const lists: Record<string, CheckpointLog[]> = {
      [AUTHORITY]: [aLog('a', [before.entry]), aLog('strangers', [], { trusted: false, ...full([before.entry], 1) })],
      [SUCCESSOR]: [aLog('b', [after.entry])],
    };
    const logs = async (id: string) => ({ complete: true, logs: lists[id]! });
    const result = await verifyHistory(record, { proofs: [before.proof, after.proof] }, { ...resolversFor(record), logs });
    expect(result.complete, describeResult(result)).toBe(true);
    expect(result.proofs).toHaveLength(2);
  });
});
