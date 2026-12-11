/**
 * A party lifts a suspension only with its own signature (R14, D25). The tests take the place of
 * an authority that wants a suspended grant back without the party: it drops the signature,
 * bends one that the party gave for something else, has the party sign in advance, or turns to
 * a representative. Each record is chained and attested again, as that authority would do it, so
 * that only the rule under test stands in its way.
 */
import { describe, expect, it } from 'vitest';
import { checkRecord, toPublicView } from '../src/index';
import {
  attest,
  decodeUtf8,
  digest,
  formatProblems,
  instructionMembers,
  pqSign,
  readIndex,
  rechain,
  signStatement,
  vectorBytes,
  type ConsentRecord,
  type RecordEvent,
} from './helpers';

const PARTICIPANT = 'p-elin';
const AUTHORITY = 'https://authority.example';
const LIKENESS = 't-likeness-campaign';
/** Event 9, the resumption, in the vectors below. */
const AT = '/state/events/8';

function vector(id: string): ConsentRecord {
  const entry = readIndex().cases.find((candidate) => candidate.id === id);
  if (entry === undefined) throw new Error(`no vector ${id}`);
  return JSON.parse(decodeUtf8(vectorBytes(entry))) as ConsentRecord;
}

/** Vector 321: the participant suspends the campaign by e-mail and signs the lifting (event 9). */
function signedResumption(): { readonly record: ConsentRecord; readonly resumed: RecordEvent } {
  const record = vector('321');
  const resumed = record.state.events[8];
  if (resumed?.type !== 'resumed' || resumed.actor !== PARTICIPANT || resumed.actor_signature === undefined) {
    throw new Error('vector 321 has no signed resumption by the participant as event 9');
  }
  return { record, resumed };
}

const likeness = (record: ConsentRecord): Record<string, unknown> => {
  const states = record.state['term_states'] as Record<string, unknown>[];
  const state = states.find((candidate) => candidate['term_id'] === LIKENESS);
  if (state === undefined) throw new Error(`no state of ${LIKENESS}`);
  return state;
};

/** Every problem as `rule pointer`, the same in the full and the public view. */
function problemsOf(record: ConsentRecord): string[] {
  const full = checkRecord(attest(rechain(record))).problems;
  const list = full.map((p) => `${p.rule} ${p.at}`);
  const open = checkRecord(toPublicView(record)).problems;
  expect(open.map((p) => `${p.rule} ${p.at}`), formatProblems(full)).toEqual(list);
  return list;
}

describe('a resumption by a party (R14, D25)', () => {
  it('is valid with the signature of the party', () => {
    expect(problemsOf(signedResumption().record)).toEqual([]);
  });

  it('breaks R14, and nothing else, without it', () => {
    const { record, resumed } = signedResumption();
    delete resumed.actor_signature;
    expect(problemsOf(record)).toEqual([`R14 ${AT}`]);
  });

  it('takes no signature of the authority in its place', () => {
    const { record, resumed } = signedResumption();
    const statement = digest(instructionMembers(resumed));
    resumed.actor_signature = signStatement(record, 'event_instruction', statement, AUTHORITY, '2026-10-24T09:58:50Z');
    expect(problemsOf(record)).toEqual([`R14 ${AT}/actor_signature/signer`]);
  });

  it('does not take effect at another instant than the party signed', () => {
    for (const instant of ['2026-10-24T10:00:01Z', '2026-10-26T08:00:00Z']) {
      const { record, resumed } = signedResumption();
      resumed.effective_at = instant;
      likeness(record)['since'] = instant;
      expect(problemsOf(record), instant).toEqual([`R7 ${AT}/actor_signature`]);
    }
  });

  it('lifts no later suspension with the signature given for an earlier one', () => {
    const again = (refSeq: number): ConsentRecord => {
      const { record, resumed } = signedResumption();
      const suspended = record.state.events[7]!;
      const later = { recorded_at: '2026-10-25T10:00:00Z', received_at: '2026-10-25T09:58:00Z', effective_at: '2026-10-25T09:58:00Z' };
      record.state.events.push({ ...suspended, ...later, seq: 10 }, { ...resumed, seq: 11, recorded_at: '2026-10-26T10:00:00Z', ref_seq: refSeq });
      return record;
    };
    // Aimed at the new suspension, the signature no longer fits the instruction.
    const aimed = problemsOf(again(10));
    expect(aimed).toContain('R7 /state/events/10/actor_signature');
    // Recorded again as it was signed, it names a suspension that is lifted already.
    const repeated = problemsOf(again(8));
    expect(repeated).toContain('R13 /state/events/10/ref_seq');
    expect(repeated).toContain('R14 /state/events/10/actor_signature');
  });
});

describe('a signature given in advance (R14)', () => {
  // The authority has the participant sign "resume suspension 10" among the papers of version 1.
  // When the participant later suspends the grant by e-mail, as event 8, it fills the record up
  // with corrections so that the suspension gets the number 10.
  it('lifts no suspension recorded after it, whatever number the authority gives that one', () => {
    const { record, resumed } = signedResumption();
    const suspended = record.state.events[7]!;
    const filler = { type: 'correction', recorded_at: '2026-10-23T09:00:00Z', effective_at: '2026-10-23T09:00:00Z', actor: AUTHORITY, channel: 'system', ref_seq: 1, note: 'Nothing to correct.' };
    const advance = { ...resumed, seq: 11, ref_seq: 10 } as RecordEvent;
    const signature = signStatement(record, 'event_instruction', digest(instructionMembers(advance)), PARTICIPANT, '2026-09-16T10:00:00Z');
    advance.actor_signature = { ...signature, key_binding: resumed.actor_signature!.key_binding! };
    record.state.events.splice(7, 2, { ...filler, seq: 8 } as unknown as RecordEvent, { ...filler, seq: 9 } as unknown as RecordEvent, { ...suspended, seq: 10 }, advance);
    expect(problemsOf(record)).toEqual(['R14 /state/events/10/actor_signature/signed_at']);
  });
});

describe('a suspension by a representative (R12, D25)', () => {
  it('is lifted by the participant, not by the representative', () => {
    expect(problemsOf(vector('145'))).toEqual([]);
    const record = vector('228');
    expect(record.state.events[8]).toMatchObject({ type: 'resumed', actor: 'p-northlight', on_behalf_of: PARTICIPANT });
    expect(record.state.events[8]).toHaveProperty('actor_signature');
    expect(problemsOf(record)).toEqual([`R12 ${AT}/actor`]);
  });
});

// Not wished for, but stated: "Evaluating a use", step 3. A consumer has to trust the authority
// this far, and these tests show how far that is.
describe('what still rests on the word of the authority', () => {
  it('whose key it is, when only the authority vouches for it', () => {
    const { record, resumed } = signedResumption();
    expect(resumed.actor_signature!.key_binding).toMatchObject({ method: 'did' });
    // A key made here, that the participant never saw.
    const forged = pqSign(record, 'event_instruction', digest(instructionMembers(resumed)), PARTICIPANT, '2026-10-24T09:58:50Z');
    const vouched = { method: 'authority_verified', custody: 'signer_held', verified_by: AUTHORITY, verified_at: '2026-10-24T09:58:50Z' };
    resumed.actor_signature = { ...forged, key_binding: vouched };
    expect(problemsOf(record)).toEqual([]);
  });

  it('who asked for a suspension that carries no signature', () => {
    const { record, resumed } = signedResumption();
    const suspended = record.state.events[7]!;
    Object.assign(suspended, { actor: AUTHORITY, channel: 'system', effective_at: suspended.recorded_at });
    delete suspended.received_at;
    Object.assign(resumed, { actor: AUTHORITY, channel: 'system' });
    delete resumed.received_at;
    delete resumed.actor_signature;
    expect(problemsOf(record)).toEqual([]);
  });
});

describe('what needs no signature (D9, D25)', () => {
  it('a suspension by a party, received by e-mail', () => {
    const { record } = signedResumption();
    expect(record.state.events[7]).toMatchObject({ type: 'suspended', actor: PARTICIPANT, channel: 'email' });
    expect(record.state.events[7]).not.toHaveProperty('actor_signature');
    record.state.events.pop();
    Object.assign(likeness(record), { status: 'suspended', since: record.state.events[7]!.effective_at });
    expect(problemsOf(record)).toEqual([]);
  });

  it('a narrowing and a withdrawal by a party', () => {
    const { record } = signedResumption();
    const [narrowed, withdrawn] = record.state.events.slice(5, 7);
    expect(narrowed).toMatchObject({ type: 'narrowed', actor: PARTICIPANT });
    expect(withdrawn).toMatchObject({ type: 'withdrawn', actor: PARTICIPANT });
    delete narrowed!.actor_signature;
    narrowed!['effective_at'] = narrowed!.received_at!;
    expect(withdrawn).not.toHaveProperty('actor_signature');
    expect(problemsOf(record)).toEqual([]);
  });

  it('the authority that lifts its own suspension', () => {
    const record = vector('003');
    expect(record.state.events[8]).toMatchObject({ type: 'resumed', actor: AUTHORITY });
    expect(record.state.events[8]).not.toHaveProperty('actor_signature');
    expect(problemsOf(record)).toEqual([]);
  });
});
