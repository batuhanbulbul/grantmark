# Test vectors of the history extension

Test vectors for the [history extension](../../history.md), draft 0.1.0. Each case is a record,
evidence about its history, and the result a verifier must reach on that evidence.

Some checkpoints are signed with `ML-DSA-65`. Node.js has such keys from version 24.6 on (24.7 in
Web Crypto), so with an earlier one these cases, and some of the [record vectors](../README.md),
cannot pass.

| File | Content |
|---|---|
| `index.json` | `{profile, count, cases: [{id, description, record, commitment?, proofs?, log?, expect}]}` |
| `records/*.json` | Records of the profile; some cases use the profile's own vectors in `../cases/` |
| `proofs/*.json` | One history proof per file, byte for byte as a verifier receives it |
| `logs/*.json` | What a log holds: an array of `{"logged_at", "entry"}`, in the order in which the log added the entries; `entry` is the text of the entry as a string |
| `tree.json` | Two trees, to test a tree builder: leaves, hashes, empty places, paths and roots |
| [`../key-sets.json`](../key-sets.json) | The example authorities' public keys, keyed by `keys_uri`, for H6 and for the entries of a log |

In `index.json`, `record`, `proofs` and `log` are paths relative to `spec/test-vectors/`;
`commitment` is the `record_commitment` itself. One log file can hold the entries of several
authorities: those of an authority are the ones whose text, read as JSON, has its id in
`checkpoint.authority_id`. No expectation depends on where a text goes that cannot be read. A
case without `log` is checked without one.

An entry is the RFC 8785 form of a signed checkpoint, and only its octets decide whether it
counts. Some logs hold texts that a JSON parser reads as the right value and that do not count:
keep the string as it is, and do not parse it and write it again.

## Expectations

Every record verifies (R0 to R20). `expect` speaks of the evidence:

- `"valid"`: no problem, and the commitment and every proof are verified.
- A rule id (`H0` to `H7`): at least one problem under that rule. A verifier may report other
  problems as well. Each case breaks one rule, as far as the rules allow.
- `"unchecked"`: no problem, but a proof is left unchecked: the response is older than the
  checkpoint, there is no log, or the log's times are missing or decrease.

Three proofs depend on their exact bytes: one repeats a member name, one is not UTF-8, and one
is written with white space, escapes and the number `7.0`. Read every file as bytes and keep
tools from rewriting them.

`key-sets.json` lists an `Ed25519`, a `PS256` and an `ML-DSA-65` key for each authority and no
`ES256` key, so the checkpoint signed with `ES256` fails H6: its signature verifies, but its key
is not listed.

A case names one log, and `expect` speaks of that log. Four cases belong together: an authority
with two logs (`logs/authority.json` and `logs/second-log.json`, the second as it stood after
checkpoint 4) has given each another version of that checkpoint. Each version is valid in one log
and fails H7 in the other, so a consumer that consults both, as the extension asks under
["Several logs"](../../history.md#several-logs), accepts neither.

The proof with a path of 257 hashes is right in all else for a verifier that takes the bit after
the last one of the index for 0. The proof with a salt of 15 octets is right in all else.

## The trees

Each entry of `trees` has the `root`, the `leaves` and the `empty_places`. A leaf is given with
its record's `index` (hexadecimal), its `leaf_hash` and its `path`, the sibling first. An empty
place is named by the bits from the root down to it, bit 0 first, so `0101` is at depth 4; its
value is the 32 octets used for it. The indexes of two records share their first 17 bits, so
their leaves stand at depth 18 and most hashes of their paths are those of empty places.

## How they were made

Records start from the [example record](../../examples/digital-double.example.json) with digests
and signatures computed again, and are marked `example: true`; they convey no consent. The leaves
of the authority's other records are invented. A second implementation, written from the
specification, built the trees, signed the checkpoints and checked every case.

Ed25519 and ES256 keys come from public seeds, ML-DSA-65 keys too, and the RSA keys were
generated once without protection. Anyone can sign with these keys, so the signatures prove
nothing. Salts and the octets of empty places come from public labels (SHA-256 of
`example history salt: …` and `example empty place: …`), so that the files can be made again:
**real ones MUST be random**, drawn afresh for each checkpoint. PS256 and ML-DSA-65 signatures
are randomized, so regenerating the vectors changes the files that hold them.

Case ids may change between versions of the extension.

## License

Same as the [`spec/` folder](../../README.md#license).
