#!/usr/bin/env bash
# Makes the interop fixtures: time-stamp tokens made by OpenSSL, not by the tests' own builder
# (tsa-helpers.ts), three of them on three signatures of one record and one that must not count.
# Test material only, see NOTICE.
# The tests do not run this; it records how the committed files were made.
#
#   interop-record.json   the example record with the three tokens, sealed again
#   interop-rsa.b64       on /agreements/0/signatures/0: `openssl ts -reply`, RSA TSA (rsa-tsa)
#   interop-ecdsa.b64     on /state/events/5/actor_signature: `openssl ts -reply`, ECDSA TSA
#                         (ec-tsa, P-256) with SHA-256, its intermediate (ec-int) in the token
#   interop-mldsa65.b64   on /authority_attestation: ML-DSA-65 TSA (mldsa65-tsa). `openssl ts`
#                         signs through PKCS #7, which has no ML-DSA, so `openssl ts -reply`
#                         makes the TSTInfo and `openssl cms -sign -cades` signs it (CMS, RFC 9882,
#                         ESSCertIDv2 with SHA-512)
#   interop-ecdsa-sha384.b64
#                         over /agreements/1/signatures/1 and not on the record: `openssl ts
#                         -reply`, the same TSA with SHA-384, which OpenSSL verifies and the
#                         profile does not count (P-256 counts only with SHA-256)
#   interop-*.txt         `openssl ts -reply -token_in -token_out -text` of each token
#
# The attestation's token is made last: the other two change what the attestation signs.
# Needs OpenSSL 3.5 or later and the repository's node_modules. Run as `bash make-interop.sh`.
set -euo pipefail
cd "$(dirname "$0")"
TSX="$(cd ../../../../.. && pwd)/node_modules/.bin/tsx"
# Git Bash on Windows would otherwise read the JSON pointers as paths. Files are named by
# relative paths only, which need no conversion.
export MSYS_NO_PATHCONV=1
WORK=interop-work
rm -rf "$WORK"
mkdir "$WORK"
trap 'rm -rf "$WORK"' EXIT
export TSA_SERIAL="$WORK/serial"
echo 01 > "$TSA_SERIAL"
RECORD=interop-record.json

imprint() { "$TSX" interop-record.ts imprint "$RECORD" "$1" | tr -d '\r\n'; }

finish() { # name pointer: base64, text report, and the token on the record
  openssl base64 -A -in "$WORK/$1.der" > "interop-$1.b64"
  openssl ts -reply -in "$WORK/$1.der" -token_in -token_out -text > "interop-$1.txt"
  "$TSX" interop-record.ts stamp "$RECORD" "$2" "interop-$1.b64"
}

"$TSX" interop-record.ts start "$RECORD"

# 1. RSA, on the participant's signature of version 1.
AT=/agreements/0/signatures/0
H=$(imprint "$AT")
openssl ts -query -digest "$H" -sha256 -cert -out "$WORK/rsa.tsq"
openssl ts -reply -config interop-tsa.cnf -section rsa -queryfile "$WORK/rsa.tsq" \
  -signer rsa-tsa.crt -inkey rsa-tsa.p8 -token_out -out "$WORK/rsa.der"
openssl ts -verify -digest "$H" -in "$WORK/rsa.der" -token_in -CAfile rsa-root.crt
finish rsa "$AT"

# 2. ECDSA, on the participant's narrowing.
AT=/state/events/5/actor_signature
H=$(imprint "$AT")
openssl ts -query -digest "$H" -sha256 -cert -no_nonce -out "$WORK/ecdsa.tsq"
openssl ts -reply -config interop-tsa.cnf -section ecdsa -queryfile "$WORK/ecdsa.tsq" \
  -signer ec-tsa.crt -inkey ec-tsa.p8 -chain ec-int.crt -token_out -out "$WORK/ecdsa.der"
openssl ts -verify -digest "$H" -in "$WORK/ecdsa.der" -token_in -CAfile ec-root.crt
finish ecdsa "$AT"

# 3. ML-DSA-65, on the attestation.
AT=/authority_attestation
H=$(imprint "$AT")
openssl ts -query -digest "$H" -sha256 -cert -no_nonce -out "$WORK/mldsa65.tsq"
openssl ts -reply -config interop-tsa.cnf -section tstinfo -queryfile "$WORK/mldsa65.tsq" \
  -signer rsa-tsa.crt -inkey rsa-tsa.p8 -token_out -out "$WORK/tstinfo-token.der"
openssl cms -verify -noverify -binary -inform DER -in "$WORK/tstinfo-token.der" -out "$WORK/tstinfo.der"
openssl cms -sign -binary -nodetach -in "$WORK/tstinfo.der" -econtent_type 1.2.840.113549.1.9.16.1.4 \
  -signer mldsa65-tsa.crt -inkey mldsa65-tsa.p8 -md sha512 -cades -nosmimecap \
  -outform DER -out "$WORK/mldsa65.der"
openssl cms -verify -binary -inform DER -in "$WORK/mldsa65.der" -CAfile mldsa-root.crt \
  -purpose timestampsign -out "$WORK/mldsa65-content.der"
cmp "$WORK/tstinfo.der" "$WORK/mldsa65-content.der"
finish mldsa65 "$AT"

# 4. ECDSA P-256 with SHA-384, on the studio's signature of version 2, kept off the record. The
# tokens on the record do not change that signature.
AT=/agreements/1/signatures/1
H=$(imprint "$AT")
openssl ts -query -digest "$H" -sha256 -cert -no_nonce -out "$WORK/ecdsa-sha384.tsq"
openssl ts -reply -config interop-tsa.cnf -section ecdsa-sha384 -queryfile "$WORK/ecdsa-sha384.tsq" \
  -signer ec-tsa.crt -inkey ec-tsa.p8 -chain ec-int.crt -token_out -out "$WORK/ecdsa-sha384.der"
openssl ts -verify -digest "$H" -in "$WORK/ecdsa-sha384.der" -token_in -CAfile ec-root.crt
openssl base64 -A -in "$WORK/ecdsa-sha384.der" > interop-ecdsa-sha384.b64
openssl ts -reply -in "$WORK/ecdsa-sha384.der" -token_in -token_out -text > interop-ecdsa-sha384.txt
