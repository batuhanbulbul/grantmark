#!/usr/bin/env bash
# Makes the test PKI of this folder: certificates (NAME.crt, PEM) and their PKCS #8 private
# keys (NAME.p8, PEM). Test material only, see NOTICE. The tests do not run this; it records
# how the committed files were made. Running it again makes new keys, so the committed tokens of
# make-interop.sh and its record would have to be made again too.
#
# Needs OpenSSL 3.5 or later (ML-DSA). Run as `bash make-pki.sh` from any folder.
set -euo pipefail
cd "$(dirname "$0")"
# Git Bash on Windows would otherwise read "/O=..." subjects as paths.
export MSYS_NO_PATHCONV=1

FROM=20200101000000Z
UNTIL=20600101000000Z
ORG="Grantmark Test PKI"
declare -A ALG

# A public exponent of 3,005 bits (2^3004 + 1), for a 3,072-bit key: the largest key OpenSSL
# takes an exponent of more than 64 bits for.
HUGE_E=0x1$(printf '%0750d' 0)1

key() { # name algorithm: rsa (2,048 bits, e = 65537), rsa:E (2,048 bits, e = E), rsaBITS, rsa-huge-e, p256, p384, p521, ed25519, ml-dsa-*
  case "$2" in
    rsa) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$1.p8" ;;
    rsa1024 | rsa4096 | rsa8192) openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:${2#rsa}" -out "$1.p8" ;;
    rsa:*) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt "rsa_keygen_pubexp:${2#rsa:}" -out "$1.p8" ;;
    rsa-huge-e) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -pkeyopt "rsa_keygen_pubexp:$HUGE_E" -out "$1.p8" ;;
    p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1.p8" ;;
    p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out "$1.p8" ;;
    p521) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve -out "$1.p8" ;;
    ed25519) openssl genpkey -algorithm ED25519 -out "$1.p8" ;;
    ml-dsa-44 | ml-dsa-65 | ml-dsa-87) openssl genpkey -algorithm "$2" -out "$1.p8" ;;
    *) echo "unknown algorithm $2" >&2; exit 1 ;;
  esac
  ALG[$1]=$2
}

# The digest option for a signing key: RSA with SHA-256, ECDSA with the hash of its curve, the
# others take none. DIGEST set for a call to root or issue overrides it.
digest() {
  case "$1" in
    rsa | rsa:* | rsa[0-9]* | rsa-huge-e | p256) echo -sha256 ;;
    p384) echo -sha384 ;;
    p521) echo -sha512 ;;
    *) ;;
  esac
}

root() { # name algorithm common-name serial [not-before not-after]; EXT set for the call: its extensions
  key "$1" "$2"
  openssl req -x509 -new -key "$1.p8" -subj "/O=$ORG/CN=$3" -config pki.cnf -extensions "${EXT:-ca}" \
    ${DIGEST:-$(digest "$2")} -set_serial "$4" -not_before "${5:-$FROM}" -not_after "${6:-$UNTIL}" -out "$1.crt"
}

issue() { # name algorithm common-name issuer extensions serial [not-before not-after]
  key "$1" "$2"
  openssl req -new -key "$1.p8" -subj "/O=$ORG/CN=$3" -config pki.cnf -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA "$4.crt" -CAkey "$4.p8" -extfile pki.cnf -extensions "$5" \
    ${DIGEST:-$(digest "${ALG[$4]}")} -set_serial "$6" -not_before "${7:-$FROM}" -not_after "${8:-$UNTIL}" -out "$1.crt"
  rm "$1.csr"
}

# RSA root and time-stamping authority. The TSA's serial has its high bit set, so its DER
# INTEGER needs a leading zero octet.
root rsa-root rsa "Test RSA Root" 0x01
issue rsa-tsa rsa "Test RSA TSA" rsa-root tsa 0x9A3C5E7F1B2D4F6081A3C5E7F9B1D3F5

# ECDSA P-256 root, intermediate and TSA.
root ec-root p256 "Test ECDSA Root" 0x02
issue ec-int p256 "Test ECDSA Intermediate" ec-root sub_ca 0x0201
issue ec-tsa p256 "Test ECDSA TSA" ec-int tsa 0x020101

# Ed25519 TSA under the RSA root.
issue ed25519-tsa ed25519 "Test Ed25519 TSA" rsa-root tsa 0x0102

# ML-DSA root and TSAs of the three parameter sets.
root mldsa-root ml-dsa-65 "Test ML-DSA Root" 0x03
issue mldsa65-tsa ml-dsa-65 "Test ML-DSA-65 TSA" mldsa-root tsa 0x0301
issue mldsa44-tsa ml-dsa-44 "Test ML-DSA-44 TSA" mldsa-root tsa 0x0302
issue mldsa87-tsa ml-dsa-87 "Test ML-DSA-87 TSA" mldsa-root tsa 0x0303

# Mixed chains: an ML-DSA TSA certified by the ECDSA root, and an ML-DSA intermediate certified
# by the ECDSA root with an ML-DSA TSA under it.
issue ec-mldsa-tsa ml-dsa-65 "Test ML-DSA TSA under ECDSA Root" ec-root tsa 0x0202
issue ec-mldsa-int ml-dsa-65 "Test ML-DSA Intermediate under ECDSA Root" ec-root sub_ca 0x0203
issue ec-mldsa-int-tsa ml-dsa-65 "Test ML-DSA TSA under ML-DSA Intermediate" ec-mldsa-int tsa 0x020301

# TSA certificates a token must not count with.
issue expired-tsa rsa "Test TSA Expired in 2020" rsa-root tsa 0x0103 20200101000000Z 20201231235959Z
issue noeku-tsa rsa "Test TSA without Extended Key Usage" rsa-root tsa_no_eku 0x0104
issue noncritical-eku-tsa rsa "Test TSA with Non-Critical Extended Key Usage" rsa-root tsa_noncritical_eku 0x0105
issue extra-eku-tsa rsa "Test TSA with serverAuth too" rsa-root tsa_extra_eku 0x0106

# Issuers that may not sign certificates, each with a TSA under it.
issue notca rsa "Test Not a CA" rsa-root not_ca 0x0107
issue notca-tsa rsa "Test TSA under Not a CA" notca tsa 0x010701
issue nokeycertsign-ca rsa "Test CA without keyCertSign" rsa-root ca_without_key_cert_sign 0x0108
issue nokeycertsign-tsa rsa "Test TSA under CA without keyCertSign" nokeycertsign-ca tsa 0x010801
issue nobc-ca rsa "Test CA without Basic Constraints" rsa-root ca_without_basic_constraints 0x0109
issue nobc-tsa rsa "Test TSA under CA without Basic Constraints" nobc-ca tsa 0x010901

# A root that certifies nothing here, and an impostor of the RSA root: the same subject and
# serial, another key, with a TSA under it.
root unrelated-root rsa "Test Unrelated Root" 0x04
root impostor-root rsa "Test RSA Root" 0x01
issue impostor-tsa rsa "Test Impostor TSA" impostor-root tsa 0x0110

# A root valid 2020 to 2030 with a TSA valid 2020 to 2060 under it.
root short-root rsa "Test Short-Lived Root" 0x05 20200101000000Z 20300101000000Z
issue short-tsa rsa "Test TSA under Short-Lived Root" short-root tsa 0x0501

# ECDSA TSAs on P-384 and P-521, under the ECDSA root, and an RSA TSA under it.
issue ec384-tsa p384 "Test ECDSA P-384 TSA" ec-root tsa 0x0204
issue ec521-tsa p521 "Test ECDSA P-521 TSA" ec-root tsa 0x0205
issue ec-rsa-tsa rsa "Test RSA TSA under ECDSA Root" ec-root tsa 0x0206

# An intermediate that the ECDSA root signed with SHA-384, which P-256 does not count with, and a
# TSA under it.
DIGEST=-sha384 issue ec-sha384-int p256 "Test Intermediate Signed with P-256 and SHA-384" ec-root sub_ca 0x0207
issue ec-sha384-int-tsa p256 "Test TSA under Intermediate Signed with SHA-384" ec-sha384-int tsa 0x020701

# Path length constraints. A root with pathlen 0 and one with pathlen 1, each with an
# intermediate of no path length of its own and a TSA under it; under pathlen 1 also a second
# intermediate with a TSA.
EXT=ca_pathlen0 root pathlen0-root p256 "Test Root with pathlen 0" 0x06
issue pathlen0-int p256 "Test Intermediate under pathlen 0" pathlen0-root sub_ca_any 0x0601
issue pathlen0-tsa p256 "Test TSA under Intermediate under pathlen 0" pathlen0-int tsa 0x060101
EXT=ca_pathlen1 root pathlen1-root p256 "Test Root with pathlen 1" 0x07
issue pathlen1-int p256 "Test Intermediate under pathlen 1" pathlen1-root sub_ca_any 0x0701
issue pathlen1-tsa p256 "Test TSA under Intermediate under pathlen 1" pathlen1-int tsa 0x070101
issue pathlen1-int2 p256 "Test Second Intermediate under pathlen 1" pathlen1-int sub_ca_any 0x070102
issue pathlen1-int2-tsa p256 "Test TSA under Second Intermediate under pathlen 1" pathlen1-int2 tsa 0x07010201

# A CA whose key usage is digitalSignature only, with a TSA under it.
issue dsonly-ca rsa "Test CA with digitalSignature Key Usage Only" rsa-root ca_digital_signature_only 0x0112
issue dsonly-tsa rsa "Test TSA under CA with digitalSignature Key Usage Only" dsonly-ca tsa 0x011201

# A TSA certificate with a critical certificate policies extension.
issue critical-policies-tsa rsa "Test TSA with Critical Certificate Policies" rsa-root tsa_critical_policies 0x0113

# RSA TSAs by public exponent: R7 allows an odd e with 2^16 < e < 2^31, so 3, 2^16 - 1, 2^31 + 1
# and 2^3004 + 1 are out and 2^31 - 1 is in. A CA with the huge exponent signs a TSA too.
issue e3-tsa rsa:3 "Test RSA TSA with Exponent 3" rsa-root tsa 0x0114
issue e65535-tsa rsa:65535 "Test RSA TSA with Exponent 65535" rsa-root tsa 0x0115
issue e2147483647-tsa rsa:2147483647 "Test RSA TSA with Exponent 2147483647" rsa-root tsa 0x0116
issue e2147483649-tsa rsa:2147483649 "Test RSA TSA with Exponent 2147483649" rsa-root tsa 0x0117
issue huge-exponent-tsa rsa-huge-e "Test RSA TSA with a 3005-bit Exponent" rsa-root tsa 0x0118
issue huge-exponent-ca rsa-huge-e "Test RSA CA with a 3005-bit Exponent" rsa-root sub_ca 0x0119
issue huge-exponent-ca-tsa rsa "Test TSA under CA with a 3005-bit Exponent" huge-exponent-ca tsa 0x011901

# RSA TSAs by key size: step 5 takes 2,048 to 4,096 bits. The tests make CAs with the 1,024-bit and
# 8,192-bit keys too.
issue rsa1024-tsa rsa1024 "Test RSA TSA with a 1024-bit Key" rsa-root tsa 0x0120
issue rsa4096-tsa rsa4096 "Test RSA TSA with a 4096-bit Key" rsa-root tsa 0x0121
issue rsa8192-tsa rsa8192 "Test RSA TSA with an 8192-bit Key" rsa-root tsa 0x0122
