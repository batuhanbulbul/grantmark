/**
 * Public types of the verifier for the consent authority record profile (spec/README.md,
 * draft 0.2.0). Rule ids are those of "Validation rules beyond JSON Schema" in that file.
 */

/**
 * `schema`: the JSON Schema (`spec/consent-authority-record.schema.json`), formats asserted.
 * `R0`–`R20`: the validation rules of spec/README.md.
 * `limit`: the record is beyond a limit of this verifier (its size, its nesting, or the work
 * the checks take), so it was not checked to the end. The record is then reported invalid.
 * `internal`: the verifier failed on this input. The record is then reported invalid.
 */
export type RuleId =
  | 'schema'
  | 'R0'
  | 'R1'
  | 'R2'
  | 'R3'
  | 'R4'
  | 'R5'
  | 'R6'
  | 'R7'
  | 'R8'
  | 'R9'
  | 'R10'
  | 'R11'
  | 'R12'
  | 'R13'
  | 'R14'
  | 'R15'
  | 'R16'
  | 'R17'
  | 'R18'
  | 'R19'
  | 'R20'
  | 'limit'
  | 'internal';

export interface Problem {
  readonly rule: RuleId;
  /**
   * JSON Pointer (RFC 6901) into the record, e.g. `/agreements/0/signatures/1`; `''` is the
   * whole record.
   */
  readonly at: string;
  readonly message: string;
}

/** A public JWK (RFC 7517) as the record carries it. */
export type Jwk = Readonly<Record<string, unknown>> & { readonly kty: string };

/** A JWK Set (RFC 7517 §5). */
export interface JwkSet {
  readonly keys: readonly Jwk[];
}

/**
 * A check that needs data from outside the record (spec/README.md, "Signing statements",
 * verifier steps 3 and 4). `at` points to the signature object.
 */
export type ExternalCheck =
  /**
   * The signer is an authority: `kid` must be listed, with this key, in the key set at
   * `keysUri`.
   */
  | {
      readonly kind: 'authority_key_set';
      readonly at: string;
      readonly signer: string;
      readonly keysUri: string;
      readonly kid: string;
      readonly jwk: Jwk;
    }
  /** `did_url` must resolve to a verification method holding this key. */
  | {
      readonly kind: 'did';
      readonly at: string;
      readonly didUrl: string;
      readonly kid: string;
      readonly jwk: Jwk;
    }
  /**
   * The certificate chain: leaf holds the key, chains to a trusted anchor, valid and not
   * revoked at `signedAt`, tied to the signer's identifier.
   */
  | {
      readonly kind: 'x509';
      readonly at: string;
      readonly x5c: readonly string[];
      readonly signedAt: string;
      readonly kid: string;
      readonly jwk: Jwk;
    }
  /**
   * An RFC 3161 time-stamp token over the signature: `token` is the record's standard base64
   * DER, `signature` the signature's own octets as the record carries them (base64url, the
   * part of `value` after `..`). The token's message imprint is the SHA-256 of those octets.
   */
  | {
      readonly kind: 'timestamp_token';
      readonly at: string;
      readonly token: string;
      readonly signature: string;
    };

/**
 * One signature of a record and its algorithm, for a consumer's own policy on which
 * algorithms it still relies on (spec/README.md, "Algorithm transition").
 */
export interface SignatureAlgorithm {
  /** JSON Pointer to the signature object. */
  readonly at: string;
  readonly signer: string;
  readonly alg: string;
  /** Whether the algorithm is a post-quantum one (`ML-DSA-65`). */
  readonly quantumResistant: boolean;
}

/** Result of the offline check: everything the record itself can prove. */
export interface CheckResult {
  /** `full` when the record carries `disclosures`, else `public`. */
  readonly view: 'full' | 'public';
  /** The record has `example: true`; it conveys no consent even when valid. */
  readonly example: boolean;
  /** Empty when the record passes the schema and R0–R20. */
  readonly problems: readonly Problem[];
  /** Checks that need outside data. Listed only when `problems` is empty. */
  readonly external: readonly ExternalCheck[];
  /** Every signature of the record, in record order. Listed only when `problems` is empty. */
  readonly signatures: readonly SignatureAlgorithm[];
}

/**
 * Sources of outside data. A resolver returns `undefined` when it cannot get the data.
 * `verifyRecord` calls it once per key set or DID URL, and makes at most `LIMITS.resolutions`
 * calls in all, key sets and DID URLs together (the serving authority's key set first, then
 * other key sets, then DID URLs). It waits for each call in turn and sets no time limit, so a
 * resolver that goes to the network needs its own timeout and a bound on the size of what it
 * fetches. A call that throws, or rejects, leaves the checks that need its answer unchecked. A
 * record may name many verification methods of one DID, so a DID resolver should fetch each
 * DID document once.
 */
export interface Resolvers {
  /** The JWK Set published at `keysUri`. An answer without an array `keys` counts as none. */
  readonly keySet?: (keysUri: string) => Promise<JwkSet | undefined>;
  /** The public key of the verification method that `didUrl` names. */
  readonly did?: (didUrl: string) => Promise<Jwk | undefined>;
  /**
   * The time-stamp authorities the consumer trusts: X.509 certificates, each standard base64
   * DER. A certificate is a trust anchor whether it is a root, an intermediate or the
   * time-stamping certificate itself. Without any, no time-stamp token is verified. Entries
   * that are not certificates are ignored, and at most `LIMITS.timestampAnchors` are read.
   */
  readonly timestampTrust?: readonly string[];
}

/** A time-stamp token that `verifyRecord` verified (spec/README.md, verifier step 5). */
export interface VerifiedTimestamp {
  /** JSON Pointer to the signature object the token is on. */
  readonly at: string;
  /** The token's `genTime`, as an ISO 8601 UTC instant with milliseconds (`2026-12-09T10:11:12.345Z`). */
  readonly time: string;
  /**
   * The algorithm of the token's signature: `ES256`, `ES384` or `ES512` (ECDSA), `RS256`,
   * `RS384` or `RS512` (RSASSA-PKCS1-v1_5), `Ed25519`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
   */
  readonly alg: string;
  /**
   * The algorithm of the signature on each certificate from the time-stamping certificate up
   * to, but not including, the trusted certificate it chains to, named as `alg` is; empty
   * when the time-stamping certificate is itself trusted. A consumer that has stopped relying
   * on an algorithm must look at these as well as at `alg`. As in a record, `ES256`,
   * `ES384` and `ES512` mean ECDSA with P-256 and SHA-256, P-384 and SHA-384, and P-521 and
   * SHA-512; any other pairing is not verified.
   */
  readonly chain: readonly string[];
  /**
   * The token's signature and every signature in `chain` are ML-DSA.
   */
  readonly quantumResistant: boolean;
  /** The subject of the time-stamping certificate: its RDNs in the certificate's order, as `O=Name`, joined by `, `. */
  readonly tsa: string;
  /** The TSA policy OID of the token, dotted decimal. */
  readonly policy: string;
}

export interface Unchecked {
  readonly check: ExternalCheck;
  /**
   * Why it was not checked, e.g. no resolver, the resolver returned nothing, more key sets and
   * DID URLs than `LIMITS.resolutions`, not supported.
   */
  readonly reason: string;
}

export interface VerifyResult {
  readonly view: 'full' | 'public';
  readonly example: boolean;
  /** No problem was found: offline, or by an external check that ran. */
  readonly valid: boolean;
  /** `valid`, and every external check ran. Only then is the record fully verified. */
  readonly complete: boolean;
  /**
   * Offline problems, then problems from external checks (key set and DID mismatches: R7, or
   * R20 for the attestation); at most `LIMITS.problems`.
   */
  readonly problems: readonly Problem[];
  readonly unchecked: readonly Unchecked[];
  /** As in `CheckResult`; empty unless `valid`. */
  readonly signatures: readonly SignatureAlgorithm[];
  /**
   * The time-stamp tokens that were verified, in record order; empty unless `valid`. A token
   * that is not listed here is in `unchecked`.
   */
  readonly timestamps: readonly VerifiedTimestamp[];
}

/**
 * `H0`–`H7`: the rules of the history extension (spec/history.md).
 * `limit`: the text of the commitment is longer than `LIMITS.historyBytes`. (A proof that is
 * gets left unchecked.)
 * `internal`: the verifier failed on this evidence, or what it was given is no
 * `HistoryEvidence`.
 */
export type HistoryRuleId = 'H0' | 'H1' | 'H2' | 'H3' | 'H4' | 'H5' | 'H6' | 'H7' | 'limit' | 'internal';

export interface HistoryProblem {
  readonly rule: HistoryRuleId;
  /** JSON Pointer into the evidence, e.g. `/commitment/digest` or `/proofs/0/leaf/seq`. */
  readonly at: string;
  readonly message: string;
  /** For H7 with `HistoryResolvers.logs`: the name of the log in which the checkpoint does not count. */
  readonly log?: string;
}

/**
 * What to check against a record's history (spec/history.md). Each document is JSON text (a
 * string or UTF-8 bytes) or a parsed JSON value. Give the text where there is one: duplicate
 * member names show only there. The evidence itself is a plain object with no other members; a
 * proof or a commitment given in its place is refused. It is read before the first resolver is
 * called, and may change after that, as may a list of log entries once the resolver has given it.
 */
export interface HistoryEvidence {
  /** The `record_commitment` of the `cawg.consent` reference that led to the record. */
  readonly commitment?: unknown;
  /** History proofs, as the authority serves them. At most `LIMITS.historyProofs` are checked. */
  readonly proofs?: readonly unknown[];
}

/** An entry of a log of checkpoints. */
export interface LogEntry {
  /**
   * The entry's text (or its UTF-8 bytes) exactly as the log holds it: the RFC 8785 form of a
   * signed checkpoint, `{checkpoint, signature}`. Not a parsed value, and not cleaned up:
   * whether an entry counts depends on its octets.
   */
  readonly entry: string | Uint8Array;
  /** When the log added the entry, by the log's clock: an instant as the profile writes them (RFC 3339, `Z`). */
  readonly loggedAt: string;
}

export interface HistoryResolvers extends Resolvers {
  /**
   * Every entry that one log the consumer trusts holds for this authority, in the order in
   * which the log added them: an empty list when there is none, `undefined` when the log
   * cannot be read. It must not choose among them, reorder or drop any, since the earlier
   * entries decide whether a later one counts (spec/history.md, "The log"). The one exception
   * is a consumer past its cut-off for a signature algorithm, which leaves out the entries
   * signed with it that the log added after the cut-off. Checking that the log itself is honest
   * is the resolver's work. The result speaks of this log only: when the authority uses several,
   * give `logs` instead. Never put the entries of two logs in one list. Called once per
   * authority, on the same terms as the other resolvers (no time limit here, and a call that
   * throws leaves the proof unchecked).
   */
  readonly checkpoints?: (authorityId: string) => Promise<readonly LogEntry[] | undefined>;
  /**
   * The logs of an authority, for a proof to be checked against each log of its checkpoint as
   * spec/history.md says ("Several logs"): `undefined` when they are not known. In place of
   * `checkpoints`; with both, no proof is checked. Called once per authority, on the same terms.
   * After a hand-over that is each authority that made one of the checkpoints: the logs of an
   * earlier one stand in its own continuity policy, not in that of the authority that serves the
   * record.
   */
  readonly logs?: (authorityId: string) => Promise<AuthorityLogs | undefined>;
  /**
   * How many log entries to read in one call in place of `LIMITS.logEntries`: a whole number, or
   * `Infinity` for no limit. Anything else leaves `LIMITS.logEntries` in force. An entry costs up
   * to about two milliseconds. With `checkpoints` it is for all authorities together. With `logs`
   * it is for each log of each authority, so that no log takes anything from another, and a log
   * with more is not checked: one call then reads at most `LIMITS.logs` times as many.
   */
  readonly maxLogEntries?: number;
}

/** The logs of one authority, as its continuity policy names them or as far as the consumer knows them. */
export interface AuthorityLogs {
  /**
   * Whether these are all the logs that the authority's continuity policy names. `false` when
   * the consumer does not have the policy: the result then says that there may be others.
   */
  readonly complete: boolean;
  /**
   * At most `LIMITS.logs`, those of the other authorities in the call included. List a log that the consumer does not trust or cannot consult too:
   * the first can show that a checkpoint does not count, and the second shows as missing.
   */
  readonly logs: readonly CheckpointLog[];
}

/** One log of an authority. */
export interface CheckpointLog {
  /** The consumer's name for the log, such as its URL, by which the result speaks of it. No two logs of an authority share one. */
  readonly name: string;
  /** Whether the consumer trusts the log to keep its promises. One that it does not trust can make a proof fail, never hold. */
  readonly trusted: boolean;
  /**
   * The log's span in the authority's policy: the `as_of` of the first checkpoint it holds and
   * of the last one, both included, as the profile writes instants (RFC 3339, `Z`). Without
   * `to` the authority still uses the log. Without `from` it is taken to hold every checkpoint
   * up to `to`.
   */
  readonly from?: string;
  readonly to?: string;
  /** The log's entries, on the terms of `HistoryResolvers.checkpoints`. Absent when the consumer does not consult the log. */
  readonly checkpoints?: (authorityId: string) => Promise<readonly LogEntry[] | undefined>;
}

/** A commitment that matches the record: the events up to `seq` are those it was made for. It gives no permission. */
export interface VerifiedCommitment {
  readonly seq: number;
  /** The `recorded_at` of the event `seq`. */
  readonly recordedAt: string;
  /**
   * The `recorded_at` of the event after it, absent when there is none. When it lies before
   * the asset's claim was signed, the claim signer used an old response or the authority
   * recorded that event later than it says.
   */
  readonly nextRecordedAt?: string;
}

/**
 * A history proof that was verified, its log included. It gives no permission. With
 * `HistoryResolvers.logs` it holds in at least one log that the consumer trusts and fails in none
 * that was checked, but some may not have been: `logs` says which, and so does
 * `HistoryResult.unchecked`.
 */
export interface VerifiedHistoryProof {
  /** JSON Pointer into the evidence, e.g. `/proofs/0`. */
  readonly at: string;
  readonly authorityId: string;
  /** The checkpoint's `number`. */
  readonly number: number;
  /** The checkpoint's `as_of`: the authority's own statement. */
  readonly asOf: string;
  /**
   * The `as_of` of the entry that counts before this one in the log, absent for the first. Among
   * this authority's checkpoints, this one is the first at or after an instant T exactly when T
   * is after `previousAsOf` and not after `asOf`. For a record that was handed over, an earlier
   * authority's checkpoint may be the one to use for T (spec/history.md, "Which terms were in
   * force at time T"). With several logs, the latest that any checked one gives within its span,
   * or the end of the span of a log that ended before this checkpoint; a log in
   * `logs.notChecked`, or another one when `logs.mayBeOthers`, may hold a later one.
   */
  readonly previousAsOf?: string;
  /**
   * When the log first added the checkpoint. The history up to `seq` is unchanged since then, not
   * since `asOf`. With several logs, the earliest time that one the consumer trusts gives.
   */
  readonly loggedAt: string;
  /** The last event that the checkpoint fixes. */
  readonly seq: number;
  /** How many events of the record come after `seq`: they rest on the authority's attestation alone. */
  readonly laterEvents: number;
  /**
   * The algorithm of the signature on the log's entry, for a consumer's own cut-off. With several
   * logs, on the entry that `loggedAt` is from, which says nothing about the others: apply a
   * cut-off to each item of `logs.checked`, or better in the resolvers, as
   * `HistoryResolvers.checkpoints` says.
   */
  readonly alg: string;
  /** Whether `alg` is a post-quantum one (`ML-DSA-65`). */
  readonly quantumResistant: boolean;
  /**
   * How many of the log's entries for this authority carry its signature and yet do not count:
   * the authority broke the order of its checkpoints, or somebody else holds one of its keys, or
   * the log does not keep its promises and shows another order. Anything but 0 deserves a look.
   * With several logs, those of all the checked ones together, also of one that the consumer
   * does not trust: `logs.checked` has them apart.
   */
  readonly conflictingEntries: number;
  /**
   * How many are not recognized as the authority's: a stranger's, or the authority's own under
   * a key that the key set seen here does not list. With several logs, as above.
   */
  readonly unrecognizedEntries: number;
  /** The logs of the checkpoint. Present exactly when `HistoryResolvers.logs` was given. */
  readonly logs?: {
    /** Those that were checked, in the order given. The checkpoint counts in each. */
    readonly checked: readonly CheckedLog[];
    /** Those that were not, with the reason: what they hold may contradict the proof. Each is in `HistoryResult.unchecked` too. */
    readonly notChecked: readonly UncheckedLog[];
    /** The consumer did not know all the logs of the authority (`AuthorityLogs.complete`). */
    readonly mayBeOthers: boolean;
  };
}

/** What one of several logs says about a checkpoint. `previousAsOf` is that of the log, whatever its span. */
export interface CheckedLog
  extends Pick<VerifiedHistoryProof, 'previousAsOf' | 'loggedAt' | 'alg' | 'quantumResistant' | 'conflictingEntries' | 'unrecognizedEntries'> {
  readonly name: string;
  readonly trusted: boolean;
}

export interface UncheckedLog {
  readonly name: string;
  readonly trusted: boolean;
  readonly reason: string;
}

export interface HistoryUnchecked {
  /** JSON Pointer into the evidence. */
  readonly at: string;
  readonly reason: string;
  /** With `HistoryResolvers.logs`, when one log of a proof was not checked: its name. */
  readonly log?: string;
}

export interface HistoryResult {
  /** What `verifyRecord` says about the record. Evidence is checked only against a valid one. */
  readonly record: VerifyResult;
  /**
   * The record is valid, and no problem was found in the evidence. It does not say that any
   * evidence was given or checked: see `commitment`, `proofs` and `unchecked`, and for a proof
   * with several logs `VerifiedHistoryProof.logs`.
   */
  readonly valid: boolean;
  /**
   * `valid`, the record is fully verified (`record.complete`), and no evidence was left
   * unchecked, in any log of its checkpoint. It is also true when no evidence was given. With
   * `HistoryResolvers.logs` it is false when a verified proof may have other logs
   * (`AuthorityLogs.complete`); with `checkpoints` it speaks of the one log.
   */
  readonly complete: boolean;
  /** At most `LIMITS.historyProblems` for each piece of evidence, so that every one that fails shows. */
  readonly problems: readonly HistoryProblem[];
  /**
   * What was not checked, and why. A proof that is verified or has a problem is here too when one
   * of the logs of its checkpoint was not checked, once for each.
   */
  readonly unchecked: readonly HistoryUnchecked[];
  /** Present when a commitment was given and matches. */
  readonly commitment?: VerifiedCommitment;
  /**
   * The proofs that were verified, in the order given. One not listed here is in `problems` or
   * `unchecked`; of those past `LIMITS.historyProofs`, only the first.
   */
  readonly proofs: readonly VerifiedHistoryProof[];
}
