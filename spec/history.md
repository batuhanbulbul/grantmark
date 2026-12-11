# History extension: a commitment in the asset, proofs from a log

**Status: draft 0.1.0 (2026-12-11), a proposal.** It belongs to the [consent authority record
profile](README.md), draft 0.2.0, and is optional: it changes nothing in that profile, its
schema or its test vectors, and a record is verified the same way without it. Experimental,
not affiliated with or endorsed by CAWG, DIF or C2PA. Not legal advice. It answers
[cawg-consent-assertion issue #14][cawg-14], which is open; the field that would carry the
commitment in an asset (`record_commitment`) is not part of the CAWG draft. Changed since the
first text of the same day: "Several logs" says what an authority with more than one log shows,
and a proof whose leaf names another record fails H2 whatever the age of the response.

A record of the profile holds its whole history as a chain of events, each carrying the digest
of the one before it (D10, R8). That shows a rewrite only to a party that kept an earlier
signed response. This extension lets others see one too:

| Evidence | Made by | Shows |
|---|---|---|
| a **record commitment** in the asset | whoever signs the asset's claim | the record's history up to that point is the one the claim signer saw |
| a **history proof** against a checkpoint in a log | the authority, with a log it does not run | the authority had committed to this history, for everyone who reads that log, when the log recorded the checkpoint |

| File | Content |
|---|---|
| [`history-proof.schema.json`](history-proof.schema.json) | JSON Schema (2020-12) of a history proof; its `$defs` hold the commitment and the signed checkpoint |
| [`test-vectors/history/`](test-vectors/history/README.md) | Test vectors |

Digests, JCS, instants, I-JSON, base64url and signature objects are those of the profile. The
*history profile* identifier is
`https://grantmark.example/spec/consent-authority-history/0.1.0`; its host is a placeholder.

## The head of a history

The *head* of a record at an instant `t` is its last event in `seq` order whose `recorded_at`
is at or before `t`. The head is named by two values: its `seq`, and its digest, the one that
the next event carries as `prev_digest`.

The head's digest fixes every event up to the head, and through their `ref_digest` every
agreement version with its signatures, every payment and every binding recorded by then. As
for a hand-over (D22), it does not fix what the authority states afresh in each response:
`authority`, `example`, `as_of`, `freshness`, `term_states` and `disclosures`.

## The commitment in the asset

The proposal is an optional member of a `cawg.consent` reference to a record of this profile:

```json
"record_commitment": { "seq": 5, "digest": "<digest of event 5>" }
```

Whoever writes the reference resolves `uri`, verifies the record, and takes the head of that
response (its last event). The member stands inside the consent assertion, so the asset's
claim signature covers it. The asset's own binding is recorded after its manifest is signed,
so the commitment names the state before that.

A consumer that finds a commitment in a reference it uses (step 5 of ["Evaluating a
use"](README.md#evaluating-a-use): the active manifest only) checks it against the record it
resolved (H1):

- If it **does not match**, or is malformed (H0), the claim signer and the authority disagree
  about the past. The consumer takes no permission from the record for this asset. It does not
  know which of the two is wrong: a claim signer can also write a false commitment. When `seq`
  is beyond the last event, it first resolves the record again, since the response may be older
  than the asset.
- If it **matches**, the events up to `seq` are those the claim signer saw. That is all. A
  match gives no permission: the state now comes from the current record, and a withdrawal,
  suspension or narrowing recorded after the commitment applies in full.

The commitment rests on the claim signer's word and dates from the claim's signature. The
claim signer may also have used an old response: the consumer can compare the time at which
the claim was signed with the `recorded_at` of the event after `seq`.

## Checkpoints

An authority that offers history proofs regularly makes a *checkpoint*: one hash, the `root`,
over the heads of all records it is in charge of (R10) at one instant, `as_of`.

```json
{
  "profile": "https://grantmark.example/spec/consent-authority-history/0.1.0",
  "authority_id": "<the authority's id, as in its records>",
  "number": 42,
  "as_of": "2026-10-28T00:00:00Z",
  "root": "<base64url, 32 octets>"
}
```

`number` names the checkpoint: 1 for the authority's first and one more for each later one. Their
`as_of` increases with it. A *signed checkpoint* is `{"checkpoint": …, "signature": …}`. The signature
object has the members `signer`, `signed_at`, `alg`, `jwk`, `kid` and `value`, made as the
profile's signatures are (D6, R7), except that `jwk` holds only the members its thumbprint
covers. It is made over this statement:

```json
{
  "profile": "<the checkpoint's profile>",
  "authority_id": "<the checkpoint's authority_id>",
  "statement": "history_checkpoint",
  "digest": "<digest of the checkpoint>",
  "signer": "<signature.signer>",
  "signed_at": "<signature.signed_at>"
}
```

### The tree

The root is that of a binary hash tree in which **the record's URI decides where its leaf
stands**. `||` joins octets, and `0x00` and `0x01` are single octets.

- The *leaf* of a record is `{"record_uri", "seq", "digest", "salt"}`: the record's
  `record_uri`, the `seq` and the digest of its head at `as_of`, and a salt of at least 16
  random octets in base64url. Its hash is `SHA-256(0x00 || UTF-8(JCS(leaf)))`.
- The *index* of a record is `SHA-256(UTF-8(record_uri))`, with `record_uri` exactly as the
  record writes it. Bit 0 is the most significant bit of its first octet, bit 255 the least
  significant bit of its last.
- The hash of a set of leaves at depth `d`, starting with all leaves at depth 0, is:
  - 32 octets drawn at random, afresh for each such place and checkpoint, for no leaf;
  - the leaf's hash for exactly one leaf;
  - otherwise `SHA-256(0x01 || left || right)`, where `left` is the hash at depth `d + 1` of
    the leaves whose index has bit `d` zero, and `right` that of the others.

The `root` is the hash at depth 0. A leaf stands at the depth where it is alone. A verifier
need not check that a leaf stands no deeper than that, and cannot tell a random hash from
another.

A record therefore has one leaf under a root, and no proof can show another. On the way down
from the root along the index's bits, each hash is that of an inner node (`0x01`) or that of a
leaf (`0x00`), never both, short of a SHA-256 collision; so every valid path along one index
ends at the same depth, in the same leaf. A tree whose leaves stand in an order the authority
chooses does not give this: it could hold two leaves for one record, with two histories, and
the authority could show each to a different consumer under the same root.

### The log

The authority publishes every signed checkpoint, whole, in a log. An entry is the RFC 8785 form
of the signed checkpoint, in UTF-8, and nothing else. The log

1. is operated, or witnessed, independently of the authority;
2. only ever appends, and shows everyone the same entries in the same order;
3. lists all its entries for an authority;
4. gives for each entry the time at which it was added, by the log's own clock. Those times
   never decrease along the entries. A verifier takes them as instants of the profile (UTC, to
   the millisecond at most).

Not every entry *counts*. A verifier goes through all the entries that the log lists for an
authority, in the order in which the log added them. An entry counts when

- its octets are the RFC 8785 form of a signed checkpoint that meets H0, with this
  `authority_id` and the same `signature.signer`, and the signature verifies with a key of the
  authority's key set (H6, `signed_at` aside);
- its `as_of` is at most five minutes later than the time at which the log added it, which
  allows for two clocks that differ;
- its `as_of` is later than that of every entry that counts and was added before it, and none
  of those has its `number`. A number may be lower than an earlier one.

Nothing else decides. Above all, a verifier never skips an entry because it finds it too long
or too costly to read: a replacement added after it would then count, for this verifier alone.
The schema bounds every member, so an entry of more than 16 KiB is no signed checkpoint. (It
allows URIs of at most 2,048 characters: a record or an authority with a longer one, which the
record profile allows, has no history proofs.) A log with more entries for the authority than
the verifier reads leaves the proof unchecked. In a log open to anyone, strangers can bring that
about with entries that name the authority, so a log SHOULD take an authority's entries from
that authority only, or the consumer needs a verifier without such a limit.

So the checkpoints that count in a log stand in one order, the same for everybody who reads that
log, sees the same key set and applies the same cut-offs. While neither of the last two changes,
the authority cannot later slip in a checkpoint for an earlier instant, or replace a checkpoint:
the first one stands. (What a change does is under ["What this does not
show"](#what-this-does-not-show).) A verifier reports how many entries do not count, in two
groups:

- *conflicting*: the first point holds, another does not. The authority broke its own order, or
  somebody else holds one of its keys, or a log that breaks its promises shows another order. An
  entry that only repeats a checkpoint that already counts (the same digest) is left out of this
  group;
- *unrecognized*: the first point does not hold. They may be a stranger's, in a log open to
  anyone, or the authority's own under a key that its key set does not show to this consumer.

Which logs a consumer trusts is its own choice, as which authorities it trusts is. A transparency
log with independent witnesses can meet the four points, and so can a public ledger. An RFC 3161
time-stamp on a checkpoint cannot by itself: it shows that the checkpoint existed, not that the
authority made no other. How a consumer verifies the log's own promises depends on the log and is
out of scope here.

The log holds one entry per checkpoint, none per record. An entry per record would tell anyone
who holds one of the participant's assets when the record changed, a withdrawal included, for
as long as the log exists, even after the record itself is gone.

### Several logs

That order holds within one log. An authority that uses two can give each another version of a
checkpoint. Both logs then keep their four promises, and the witnesses of neither see anything
wrong: they vouch for what one log shows, and do not compare it with another. A consumer that
reads one log accepts the version that counts there. One that reads both accepts neither.

The authority's continuity policy (`authority.continuity.policy_uri`) therefore names every log
it uses, each with its *span*: from the `as_of` of the first checkpoint the log holds to that of
the last one, both included, and without an end while the authority uses the log. This extension
does not define the form of that list. The *logs of a checkpoint* are those whose span holds its
`as_of`. A checkpoint in no span has no log, and its proof fails H7. A consumer that does not have
the policy does not know the logs of a checkpoint: it checks the proof against the logs it knows
of, and says that there may be others.

A verifier checks H7 against one log at a time. A consumer SHOULD have the proof checked against
all the logs of the checkpoint, at least one of which it has to trust. A log is *not checked*
when the consumer does not consult it, when it cannot be read, or when the verifier leaves the
proof unchecked against it, as it does when the log's times decrease. For a checkpoint that has a
log, the first of these that applies decides:

1. The checkpoint does not count in a log that was checked: H7 fails, whatever the others show.
2. No log that the consumer trusts was checked: the proof is left unchecked.
3. Some log was not checked: the proof is verified against the others, and the consumer says
   which log is missing.
4. The checkpoint counts in all its logs: the proof is verified.

Two consumers that see the same key set and apply the same cut-offs cannot accept two versions of
a checkpoint when both check it against the same log and that log keeps its promises. Two logs
each are not always enough for that: of four, each consumer can take two that the other does not.
A log that the consumer does not trust cannot make a proof hold, but it can make one fail, by
leaving an entry out or showing another order. So the consumer says in which log H7 failed.

After a hand-over, the record names only the policy of the authority that serves it. The logs of
an earlier authority stand in that authority's own policy, which the consumer has to find by
other means. What the successor says about them is the successor's word.

## The history proof

```json
{
  "profile": "https://grantmark.example/spec/consent-authority-history/0.1.0",
  "leaf": { "record_uri": "…", "seq": 5, "digest": "…", "salt": "…" },
  "path": ["<sibling of the leaf>", "…", "<child of the root>"],
  "signed_checkpoint": { "checkpoint": { }, "signature": { } }
}
```

`path` holds the hash beside each node on the way from the leaf up to the root, without the
root. It is empty when the authority's tree has one leaf. With `n` hashes in `path`, the leaf
stands at depth `n`. A verifier sets `hash` to the leaf's hash and, for `i` from 0 to `n - 1`,
lets `b` be bit `n - 1 - i` of the index and sets `hash` to
`SHA-256(0x01 || hash || path[i])` if `b` is 0 and to `SHA-256(0x01 || path[i] || hash)` if it
is 1. It computes the index itself, from `record_uri`.

### Serving proofs

The response to `GET record_uri` names the proofs in a `Link` header (RFC 8288) with the
relation `https://grantmark.example/rel/history-proof`. The target is an `https` URI without a
query, on the origin that served the record. A `GET` on it returns, as `application/json`, the
proof for the authority's latest checkpoint that holds the record; with `?checkpoint=<number>`
it returns the proof for that checkpoint. A consumer follows no target on another origin. The
header is not signed and needs no signature: a proof is checked against the log, wherever it
came from, and a missing one shows nothing.

## Validation rules

They apply to a record that verifies (R0–R20). A verifier reports a failure under its rule. It
need not go on to the other rules after H0 fails, nor ask for outside data after any has.

- **H0** The commitment matches `$defs/recordCommitment` of the schema, and the proof the
  schema, with the `format` keywords asserted; both are I-JSON, as R0 asks of a record. Every base64url value, the two parts of
  `signature.value` and the members of `jwk` included, is the canonical encoding of its octets.
- **H1** *(commitment)* The record has an event `seq`, and its digest is `digest`.
- **H2** `leaf.record_uri` is the record's `record_uri`, character by character. The record
  has an event `leaf.seq`, and its digest is `leaf.digest`.
- **H3** The leaf is the record's head at the checkpoint's `as_of`: the event `leaf.seq` was
  recorded at or before `as_of`, and the event after it, if there is one, was recorded after
  `as_of`.
- **H4** The path leads from the leaf to `root`.
- **H5** `authority_id` is the authority in charge of the record at `as_of`, by the hand-overs
  recorded at or before it (R10), and `signature.signer` is `authority_id`. Ids are compared
  character by character.
- **H6** The checkpoint's signature verifies as R7 asks, over the statement above, and its key
  is listed in the authority's key set, as step 4 under ["Signing
  statements"](README.md#signing-statements) finds and reads it. `signed_at` is not before
  `as_of`.
- **H7** The log holds an entry with this checkpoint (the same digest), and that entry counts
  ("The log"). Where the checkpoint has several logs, the consumer puts the results together
  ("Several logs").

**An older response.** When the leaf names this record, `leaf.seq` is beyond the record's last
event and `as_of` is not before the record's `state.as_of`, the response was made before the
checkpoint, which an honest authority and a cache can bring about. The verifier cannot check
the proof against this response. It reports the proof as not checked, judges none of H2 to H7,
and the consumer resolves the record again. A fresh response ("Evaluating a use", step 2) dated
after the checkpoint settles the matter: there, missing events fail H2. Until the consumer gets
one, nothing is shown. A leaf that names another record fails H2 at once, since `record_uri` is
the same in every response.

H6 and H7 need data from outside: the key set and the log. A verifier that lacks either does
not report the proof as verified, nor as false. The same goes for a log whose times are missing
or decrease along its entries. A verifier may also leave a proof unchecked beyond limits that
it documents, for example on the number of entries of a log.

H3 fails when the authority dated an event (`recorded_at`) at or before the `as_of` of a
checkpoint that does not hold it.

The verifier reports for each proof the checkpoint's `number` and `as_of`, the `as_of` of the
entry that counts before it, when the log added it, the algorithm of the signature on that
entry, the `seq` the checkpoint fixes, and how many events came after. Those later events rest on the authority's attestation
until a later checkpoint holds them.

A verifier that reports no failure has not thereby verified anything: it also says which evidence
it verified, and which it left unchecked.

## Which terms were in force at time T

1. Among the entries that count, take the first checkpoint with `as_of` at or after T. When the
   record was handed over, look at the entries of every authority that was in charge, each in
   its own logs, and take the first whose authority was in charge at that `as_of` (H5). When an
   authority has several logs, take the earliest that any of them gives within its span; H7 then
   asks for it in each of its logs.
2. Resolve the record, fetch the proof for that checkpoint, and verify both.
3. Derive the state at T ("Deriving the state") from all events. An event recorded after the
   checkpoint can still take effect at or before T, such as a withdrawal received before T but
   recorded late; the proof shows which events the authority had recorded by `as_of`, and so
   which of them came later.

This shows that the history up to `leaf.seq` has not changed **since the log added the
checkpoint**, not since T. A consumer sets how long after T, and after `as_of`, it accepts the
log's time; a checkpoint dated long before the log added it shows nothing about the time in
between. If the authority gives no proof for the checkpoint of step 1, nothing is shown, and
the consumer says so rather than rely on a later one.

A proof never gives permission, and never replaces the current record for a use today.

## Watching a record

One checkpoint holds one leaf for a record, but a later checkpoint can hold a leaf that
contradicts it. The log makes such a rewrite provable, not impossible: somebody has to compare.
Whoever checks the proofs of every checkpoint against the current record finds it, since the
rewritten record fails H2 or H3 at each checkpoint that holds an event the rewrite changed or
removed, or that was made between the date of an event added later and its adding. The
participant, or a service acting for the participant, is best placed to do that; a consumer can
ask for the proof of any earlier checkpoint. Someone who watches a log also looks at the
conflicting entries and at gaps in the authority's numbers, and compares the authority's logs.
Two different checkpoints with one number or one `as_of`, each in its own log, carry the
signatures that prove the split to anyone: the authority made both, or somebody else holds one
of its keys. A checkpoint that one log holds, and another whose span holds its `as_of` does not,
is a sign of the same without that proof.

## What an authority does

- It picks as `as_of` an instant after which it records no event with a `recorded_at` at or
  before it, and includes every record it is in charge of then that has a head then.
- It makes checkpoints at a fixed interval, also when nothing changed, and states the interval
  and its logs in its continuity policy (`authority.continuity.policy_uri`). It publishes each
  one before it makes the next, and looks whether it counts: when the number is taken, by a
  mistake or by a stolen key, it goes on with the next free one.
- It uses few logs. One that meets the four points is enough. A second one is there for the day
  the first one ends: earlier checkpoints can then still be checked against the second, though no
  longer against both. It shows nothing more to a consumer that reads only one, and each log is
  one more that can make a proof fail. An authority that uses several publishes the same signed
  checkpoint in each before it makes the next, with a number that is free in all of them, and
  looks whether it counts in each. (A checkpoint made again has other salts, so another root, and
  splits the logs.) When a log is gone for good, the policy ends its span with the last
  checkpoint that the log took.
- It draws a fresh salt for each leaf of each checkpoint, and fresh random octets for each
  empty place. Otherwise the hashes in a path would show the holder of a neighbouring proof
  when the records under them last changed, and where no record stands.
- It serves the proofs of all its checkpoints for as long as it serves the record, and gives
  them to the authority it hands the record to. An authority that receives a record holds it
  before it makes a checkpoint with `as_of` at or after the hand-over's `recorded_at`; the two
  agree on that time. Otherwise a checkpoint lacks the record, and nothing can be shown at it.
- It signs checkpoints with a key that the key set of each of its records lists. It lists the key
  before it signs the first checkpoint with it, and keeps it listed for as long as it serves
  proofs for those checkpoints. A key taken off the
  list takes every checkpoint signed with it along: their proofs fail H6. It SHOULD use
  `ML-DSA-65` on the terms of ["Algorithm transition"](README.md#algorithm-transition). For a
  consumer past its cut-off for an algorithm, an entry signed with it counts only when a log it
  still relies on added the entry before the cut-off.

## What this does not show

- **What the authority left out.** An instruction that the authority received and never
  recorded is in no event, so no digest covers it. The participant has to look.
- **A rewrite before the log's time**: between the event and the first checkpoint that holds it,
  or between `as_of` and the time the log added the checkpoint. The interval bounds it.
- **What other checkpoints hold.** One proof speaks for one checkpoint. An authority can put one
  history in some checkpoints and another in others, and each proof verifies against the record
  that goes with it. Only proofs for the same checkpoint cannot differ; see "Watching a record".
- **That a record is missing from a checkpoint.** There is no proof of absence. An authority that
  gives no proof may have left the record out, lost the proof, or have something to hide.
- **A fork or a false date at a hand-over.** The authority that hands a record over can do so
  twice, or date the hand-over back, so that its own later checkpoints no longer speak for the
  record (H5); one successor that plays along is enough (open question 10 of the profile). A
  long gap between T and the successor's first checkpoint is a sign of it.
- **What another log holds**, to a consumer that consults only some of the checkpoint's logs
  ("Several logs").
- **Two faces outside the log.** An authority that shows consumers different key sets, or
  continuity policies that name different logs, can keep them apart. It can also change the logs
  or their spans in its policy later. This extension asks for no signature on the policy: a
  consumer that keeps the policies it saw can tell, but cannot prove it to others.
- **A change of the key set.** The key set decides which entries count, and an entry that counts
  decides about those after it. So an authority can log two checkpoints for the same instant
  under two keys, list one of the keys, and change the outcome later. If it takes that key off
  the list and adds the other, the checkpoint that counted fails H6. If it only adds the other
  key, and the entry signed with it came first in the log, that entry now counts and the one
  that counted fails H7. The entry that does not count shows as unrecognized while its key is
  not listed, like a stranger's, and as conflicting once it is. A consumer that keeps the key
  sets it saw can tell what changed (open question 11 of the profile).
- **Different cut-offs.** A consumer past its cut-off for an algorithm leaves out the entries
  signed with it that the log added after the cut-off, and the next entry for the same instant
  counts in their place. Another consumer, without the cut-off, reaches another result on the
  same log. Judging the log without the cut-off as well shows whether there is such an entry.
- **A stolen key.** Whoever holds a key that the key set lists can add checkpoints that count,
  and while they keep adding them, the authority's own come too late or find their number taken.
  This ends when the key is taken off the list, which also ends the proofs of the checkpoints
  made with it. Checkpoints that counted before the theft keep counting until then.
- **Who is right about a commitment** that does not match, without a proof for a checkpoint
  near the time at which the asset was signed.

## Privacy

- The log shows the authority's name and how often it makes checkpoints, and nothing about its
  records, not even their number.
- A proof shows, from the length of `path`, very roughly how many records the authority holds,
  and that another record's index shares the first bits of this one. To someone who can guess
  record URIs that makes a guess a little more or less likely; URIs that cannot be guessed
  avoid it.
- A commitment stays in a published asset for good. It is equal in all assets signed between
  two events of a record and so links them, as the `uri` beside it already does. A profile that
  gives each asset its own URI would need to salt it. After the record is deleted, the
  commitment still shows how many events the record had when the asset was signed. It reveals no
  term, but like a leaf it lets anyone who kept a copy of the record confirm it.

[cawg-14]: https://github.com/decentralized-identity/cawg-consent-assertion/issues/14
