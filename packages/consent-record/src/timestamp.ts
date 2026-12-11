/**
 * RFC 3161 time-stamp tokens on the signatures of a record (spec/README.md, "Signing
 * statements", verifier step 5). A token is a CMS SignedData (RFC 5652) whose content is a
 * TSTInfo; it counts when its message imprint is the SHA-256 of the signature, and its signer
 * is a time-stamping certificate that chains, through certificates valid at the token's time,
 * to a certificate the consumer trusts.
 *
 * Not checked, as the spec says: revocation, name constraints and policy constraints. A
 * certificate with a critical extension that is not processed here is not used. Only DER is
 * read; a BER token is left unchecked.
 */
import { createHash, X509Certificate, verify as cryptoVerify, constants, type KeyObject } from 'node:crypto';
import {
  DerError,
  TAG,
  booleanOf,
  children,
  context,
  equalBytes,
  expectTag,
  integerOctets,
  oidOf,
  parseDer,
  smallInteger,
  timeOf,
  type Der,
} from './der';
import { fromBase64url } from './encoding';
import { LIMITS } from './limits';
import type { VerifiedTimestamp } from './types';

/** A token that cannot be verified, and why. */
export class TokenError extends Error {}

const OID = {
  signedData: '1.2.840.113549.1.7.2',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  timeStamping: '1.3.6.1.5.5.7.3.8',
  basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15',
  extKeyUsage: '2.5.29.37',
  subjectKeyId: '2.5.29.14',
} as const;

/** The critical extensions this check processes; a certificate with another one is not used. */
const KNOWN_CRITICAL = new Set<string>([OID.basicConstraints, OID.keyUsage, OID.extKeyUsage, OID.subjectKeyId]);

/** TSTInfo's optional elements in their order: accuracy, ordering, nonce, tsa, extensions. */
const TST_OPTIONAL: readonly number[] = [TAG.sequence, TAG.boolean, TAG.integer, context(0, true), context(1, true)];

const HASHES: Readonly<Record<string, 'sha256' | 'sha384' | 'sha512'>> = {
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
};

interface SigAlg {
  /** Name in `VerifiedTimestamp.alg`. */
  readonly name: string;
  readonly kind: 'rsa' | 'ec' | 'ed25519' | 'ml-dsa';
  /** The hash the OID fixes; none for a bare key algorithm. */
  readonly hash?: 'sha256' | 'sha384' | 'sha512';
  readonly keyType: string;
}

/** Signature algorithms of certificates and of tokens (RFC 4055, 5758, 8410, 8419, 9881, 9882). */
const SIG_ALGS: Readonly<Record<string, SigAlg>> = {
  '1.2.840.113549.1.1.11': { name: 'RS256', kind: 'rsa', hash: 'sha256', keyType: 'rsa' },
  '1.2.840.113549.1.1.12': { name: 'RS384', kind: 'rsa', hash: 'sha384', keyType: 'rsa' },
  '1.2.840.113549.1.1.13': { name: 'RS512', kind: 'rsa', hash: 'sha512', keyType: 'rsa' },
  '1.2.840.10045.4.3.2': { name: 'ES256', kind: 'ec', hash: 'sha256', keyType: 'ec' },
  '1.2.840.10045.4.3.3': { name: 'ES384', kind: 'ec', hash: 'sha384', keyType: 'ec' },
  '1.2.840.10045.4.3.4': { name: 'ES512', kind: 'ec', hash: 'sha512', keyType: 'ec' },
  '1.3.101.112': { name: 'Ed25519', kind: 'ed25519', keyType: 'ed25519' },
  '2.16.840.1.101.3.4.3.17': { name: 'ML-DSA-44', kind: 'ml-dsa', keyType: 'ml-dsa-44' },
  '2.16.840.1.101.3.4.3.18': { name: 'ML-DSA-65', kind: 'ml-dsa', keyType: 'ml-dsa-65' },
  '2.16.840.1.101.3.4.3.19': { name: 'ML-DSA-87', kind: 'ml-dsa', keyType: 'ml-dsa-87' },
};
/** rsaEncryption as a CMS signature algorithm: the digest algorithm names the hash (RFC 5754). */
const RSA_ENCRYPTION = '1.2.840.113549.1.1.1';

const RSA_MIN_BITS = 2048;
const RSA_MAX_BITS = 4096;
const EC_CURVES = new Set(['prime256v1', 'secp384r1', 'secp521r1']);
const MAX_CHAIN = 6;
/** The curve each ECDSA hash goes with, so that `ES256` means what it means in a record. */
const EC_HASH: Readonly<Record<string, string>> = { prime256v1: 'sha256', secp384r1: 'sha384', secp521r1: 'sha512' };

/** A certificate, read for what this check needs. */
interface Cert {
  readonly id: string;
  readonly raw: Uint8Array;
  readonly node: X509Certificate;
  readonly key: KeyObject;
  readonly issuer: Uint8Array;
  readonly subject: Uint8Array;
  /** Issuer and subject are the same octets. */
  readonly selfIssued: boolean;
  readonly serial: Uint8Array;
  readonly notBefore: number;
  readonly notAfter: number;
  readonly sigAlg: string;
  readonly ski?: Uint8Array;
  readonly ca: boolean;
  readonly pathLen?: number;
  /** First octet of the key usage bits; undefined without the extension. */
  readonly keyUsage?: number;
  readonly eku?: { readonly critical: boolean; readonly oids: readonly string[] };
}

/** What a `verifyRecord` call trusts, read once, and the signature checks it has done. */
export interface TimestampTrust {
  readonly anchors: ReadonlyMap<string, Cert>;
  readonly issued: Map<string, boolean>;
  /** Chain signature checks left for the whole call. */
  readonly checks: { left: number };
}

/**
 * Reads the trusted certificates; entries that are not certificates are skipped. Undefined
 * when there are none, in which case no token can be verified.
 */
export function loadTrust(entries: readonly string[] | undefined): TimestampTrust | undefined {
  if (!Array.isArray(entries)) return undefined;
  const anchors = new Map<string, Cert>();
  for (const entry of entries.slice(0, LIMITS.timestampAnchors) as unknown[]) {
    if (typeof entry !== 'string' || entry.length > 4 * LIMITS.timestampBytes) continue;
    try {
      const raw = decodeBase64(entry);
      const cert = readCertificate(raw);
      anchors.set(cert.id, cert);
    } catch {
      // Not a certificate this check can use: it trusts nothing through it.
    }
  }
  return anchors.size === 0 ? undefined : { anchors, issued: new Map(), checks: { left: LIMITS.timestampChainChecksPerCall } };
}

/**
 * Verifies one token over `signature` (base64url octets of the record's JWS signature).
 * Throws a `TokenError` saying why it cannot.
 */
export function verifyToken(at: string, token: string, signature: string, trust: TimestampTrust): VerifiedTimestamp {
  try {
    return verifyTokenOrThrow(at, token, signature, trust);
  } catch (error) {
    if (error instanceof TokenError) throw error;
    if (error instanceof DerError) throw new TokenError(`the token is malformed: ${error.message}`);
    throw new TokenError('the token could not be verified');
  }
}

function verifyTokenOrThrow(at: string, token: string, signature: string, trust: TimestampTrust): VerifiedTimestamp {
  if (token.length > 4 * Math.ceil(LIMITS.timestampBytes / 3)) throw new TokenError('the token is larger than this verifier reads');
  const bytes = decodeBase64(token);
  if (bytes.length > LIMITS.timestampBytes) throw new TokenError('the token is larger than this verifier reads');
  const imprint = createHash('sha256').update(fromBase64url(signature)).digest();

  // ContentInfo -> SignedData
  const contentInfo = children(expectTag(parseDer(bytes), TAG.sequence, 'ContentInfo'), 2);
  if (oidOf(contentInfo[0], 'contentType') !== OID.signedData) throw new TokenError('the token is not CMS SignedData');
  const wrapper = expectTag(contentInfo[1], context(0, true), 'content');
  const signedDataItems = children(expectTag(onlyChild(wrapper), TAG.sequence, 'SignedData'), 8);
  const version = smallInteger(signedDataItems[0], 'SignedData version');
  if (version !== 3) throw new TokenError('SignedData version is not 3');
  expectTag(signedDataItems[1], TAG.set, 'digestAlgorithms');
  const encap = children(expectTag(signedDataItems[2], TAG.sequence, 'encapContentInfo'), 2);
  if (oidOf(encap[0], 'eContentType') !== OID.tstInfo) throw new TokenError('the content is not a TSTInfo');
  const eContent = expectTag(onlyChild(expectTag(encap[1], context(0, true), 'eContent')), TAG.octetString, 'eContent').body;

  // certificates [0], crls [1], signerInfos, in this order, each at most once.
  let certDers: Der[] = [];
  let signerInfos: Der | undefined;
  let stage = 0;
  for (const item of signedDataItems.slice(3)) {
    if (item.tag === context(0, true) && stage < 1) {
      certDers = children(item, LIMITS.timestampCertificates).filter((der) => der.tag === TAG.sequence);
      stage = 1;
    } else if (item.tag === context(1, true) && stage < 2) {
      stage = 2; // CRLs: not used.
    } else if (item.tag === TAG.set && stage < 3) {
      signerInfos = item;
      stage = 3;
    } else {
      throw new TokenError('SignedData has an unexpected element');
    }
  }
  if (!signerInfos) throw new TokenError('SignedData has no signer');
  const signers = children(signerInfos, 2);
  if (signers.length !== 1) throw new TokenError('the token must have exactly one signer');

  // TSTInfo
  const tst = children(expectTag(parseDer(eContent), TAG.sequence, 'TSTInfo'), 16);
  if (smallInteger(tst[0], 'TSTInfo version') !== 1) throw new TokenError('TSTInfo version is not 1');
  const policy = oidOf(tst[1], 'TSTInfo policy');
  const imprintItems = children(expectTag(tst[2], TAG.sequence, 'messageImprint'), 2);
  const imprintAlg = children(expectTag(imprintItems[0], TAG.sequence, 'imprint algorithm'), 2);
  if (oidOf(imprintAlg[0], 'imprint algorithm') !== '2.16.840.1.101.3.4.2.1') throw new TokenError('the message imprint is not SHA-256');
  checkNullParameters(imprintAlg[1]);
  const hashed = expectTag(imprintItems[1], TAG.octetString, 'hashedMessage').body;
  if (!equalBytes(hashed, imprint)) throw new TokenError('the message imprint is not the SHA-256 of the signature');
  integerOctets(tst[3], 'TSTInfo serialNumber');
  const genTime = timeOf(expectTag(tst[4], TAG.generalizedTime, 'genTime'), 'genTime', true);
  let tsaName: Uint8Array | undefined;
  let last = -1;
  for (const extra of tst.slice(5)) {
    const place = TST_OPTIONAL.indexOf(extra.tag);
    if (place !== -1 && place <= last) throw new TokenError('TSTInfo repeats an element or has one out of order');
    last = place;
    if (extra.tag === TAG.sequence || extra.tag === TAG.boolean || extra.tag === TAG.integer) continue; // accuracy, ordering, nonce
    if (extra.tag === context(0, true)) {
      const name = expectTag(onlyChild(extra), context(4, true), 'TSTInfo tsa (only a directoryName is read)');
      tsaName = onlyChild(name).raw;
    } else if (extra.tag === context(1, true)) {
      for (const extension of children(extra, 16)) {
        const parts = children(extension, 3);
        if (parts.length === 3 && booleanOf(parts[1], 'extension critical')) throw new TokenError('TSTInfo has a critical extension');
      }
    } else {
      throw new TokenError('TSTInfo has an unexpected element');
    }
  }

  // SignerInfo
  const certs = readCerts(certDers);
  const info = children(expectTag(signers[0], TAG.sequence, 'SignerInfo'), 8);
  const infoVersion = smallInteger(info[0], 'SignerInfo version');
  const sid = info[1];
  const named = signerCandidates(sid, infoVersion, certs, trust);
  const digestAlgorithm = children(expectTag(info[2], TAG.sequence, 'digest algorithm'), 2);
  const digestHash = HASHES[oidOf(digestAlgorithm[0], 'digest algorithm')];
  if (!digestHash) throw new TokenError('the signer digest algorithm is not SHA-2');
  checkNullParameters(digestAlgorithm[1]);
  const signedAttrs = expectTag(info[3], context(0, true), 'signedAttrs');
  const sigAlgItems = children(expectTag(info[4], TAG.sequence, 'signature algorithm'), 2);
  const sigOid = oidOf(sigAlgItems[0], 'signature algorithm');
  const tokenSignature = expectTag(info[5], TAG.octetString, 'signature').body;
  const rest = info.slice(6); // only unsignedAttrs may follow, and they are not used
  if (rest.length > 1 || (rest[0] !== undefined && rest[0].tag !== context(1, true))) throw new TokenError('SignerInfo has an unexpected element');

  const sigAlg = tokenSigAlg(sigOid, digestHash);
  if (!sigAlg) throw new TokenError(`the signature algorithm ${sigOid} is not supported`);

  // Signed attributes: content type, message digest, signing certificate.
  const attrs = signedAttributes(signedAttrs);
  const contentType = onlySingle(attrs.get(OID.contentType), 'contentType attribute');
  if (oidOf(contentType, 'contentType attribute') !== OID.tstInfo) throw new TokenError('the contentType attribute is not id-ct-TSTInfo');
  const messageDigest = expectTag(onlySingle(attrs.get(OID.messageDigest), 'messageDigest attribute'), TAG.octetString, 'messageDigest').body;
  if (!equalBytes(messageDigest, createHash(digestHash).update(eContent).digest())) throw new TokenError('the messageDigest attribute does not match the TSTInfo');
  const signer = signerAmong(named, onlySingle(attrs.get(OID.signingCertificateV2), 'signingCertificateV2 attribute'));

  // TSA name, if the TSTInfo gives one
  if (tsaName && !equalBytes(tsaName, signer.subject)) throw new TokenError('TSTInfo names another TSA than the signer certificate');

  // The signer certificate and its chain
  checkTimeStampingCertificate(signer, genTime);
  const path = buildPath(signer, certs, trust, genTime);

  // The signature over the signed attributes
  const toBeSigned = Uint8Array.from(signedAttrs.raw);
  toBeSigned[0] = TAG.set;
  if (!verifySignature(sigAlg, signer.key, toBeSigned, tokenSignature)) throw new TokenError('the token signature does not verify');

  const chain = path.slice(0, -1).map((cert) => SIG_ALGS[cert.sigAlg]!.name);
  const quantumResistant = sigAlg.kind === 'ml-dsa' && chain.every((name) => name.startsWith('ML-DSA-'));
  return {
    at,
    time: new Date(genTime).toISOString(),
    alg: sigAlg.name,
    chain,
    quantumResistant,
    tsa: signer.node.subject.split('\n').join(', '),
    policy,
  };
}

function decodeBase64(text: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw new TokenError('not base64');
  const bytes = Buffer.from(text, 'base64');
  if (bytes.toString('base64') !== text) throw new TokenError('not the canonical base64 encoding');
  return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function onlyChild(der: Der): Der {
  const items = children(der, 1);
  if (items.length !== 1) throw new TokenError('an element that must hold one element holds another count');
  return items[0]!;
}

function onlySingle(values: Der | undefined, what: string): Der {
  if (!values) throw new TokenError(`the ${what} is missing`);
  return onlyChild(values);
}

/** An AlgorithmIdentifier's parameters, where only absent or NULL is meant. */
function checkNullParameters(parameters: Der | undefined): void {
  if (parameters === undefined) return;
  if (parameters.tag !== TAG.null || parameters.body.length !== 0) throw new TokenError('unexpected algorithm parameters');
}

/** The token signature algorithm, given the signer's digest algorithm. */
function tokenSigAlg(oid: string, digest: 'sha256' | 'sha384' | 'sha512'): SigAlg | undefined {
  if (oid === RSA_ENCRYPTION) {
    const bits = digest.slice(3);
    return { name: `RS${bits}`, kind: 'rsa', hash: digest, keyType: 'rsa' };
  }
  const alg = SIG_ALGS[oid];
  if (!alg) return undefined;
  // A hash the algorithm fixes must be the signer's digest algorithm.
  if (alg.hash !== undefined && alg.hash !== digest) return undefined;
  if (alg.kind === 'ed25519' && digest !== 'sha512') return undefined; // RFC 8419 §3.1
  return alg;
}

/** The attributes of the signed attributes by type; one occurrence of each type. */
function signedAttributes(signedAttrs: Der): Map<string, Der> {
  const out = new Map<string, Der>();
  for (const attribute of children(signedAttrs, 16)) {
    const parts = children(expectTag(attribute, TAG.sequence, 'attribute'), 2);
    const type = oidOf(parts[0], 'attribute type');
    if (out.has(type)) throw new TokenError(`the signed attributes repeat ${type}`);
    out.set(type, expectTag(parts[1], TAG.set, 'attribute values'));
  }
  return out;
}

/** RFC 5816: the first ESSCertIDv2 must hold the hash of the signer certificate. Later ones are not used. */
function checkSigningCertificate(value: Der, signer: Cert): void {
  const outer = children(expectTag(value, TAG.sequence, 'SigningCertificateV2'), 2);
  const ids = children(expectTag(outer[0], TAG.sequence, 'certs'), 16);
  const first = children(expectTag(ids[0], TAG.sequence, 'ESSCertIDv2'), 3);
  let index = 0;
  let hash: 'sha256' | 'sha384' | 'sha512' = 'sha256';
  if (first[0]?.tag === TAG.sequence) {
    const algorithm = children(first[0], 2);
    const named = HASHES[oidOf(algorithm[0], 'ESSCertIDv2 hash algorithm')];
    if (!named) throw new TokenError('the signing certificate hash is not SHA-2');
    hash = named;
    index = 1;
  }
  const certHash = expectTag(first[index], TAG.octetString, 'certHash').body;
  if (!equalBytes(certHash, createHash(hash).update(signer.raw).digest())) {
    throw new TokenError('the signing certificate attribute does not match the signer certificate');
  }
  if (first.length > index + 2) throw new TokenError('ESSCertIDv2 has an unexpected element');
  // issuerSerial, when given, names the signer certificate's issuer and serial number too.
  const issuerSerial = first[index + 1];
  if (issuerSerial !== undefined) {
    const parts = children(expectTag(issuerSerial, TAG.sequence, 'issuerSerial'), 2);
    const names = children(expectTag(parts[0], TAG.sequence, 'issuerSerial issuer'), 16);
    const named = names.some((name) => name.tag === context(4, true) && equalBytes(onlyChild(name).raw, signer.issuer));
    if (!named || !equalBytes(integerOctets(parts[1], 'issuerSerial serial'), signer.serial)) {
      throw new TokenError('the signing certificate attribute names another issuer or serial number than the signer certificate');
    }
  }
}

// ---- certificates --------------------------------------------------------------------------

function readCerts(ders: readonly Der[]): Cert[] {
  const out: Cert[] = [];
  for (const der of ders) {
    try {
      out.push(readCertificate(der.raw));
    } catch {
      // A certificate this check cannot read is no use as a link; the chain looks elsewhere.
    }
  }
  return out;
}

function readCertificate(raw: Uint8Array): Cert {
  const top = children(expectTag(parseDer(raw), TAG.sequence, 'Certificate'), 3);
  const tbs = children(expectTag(top[0], TAG.sequence, 'tbsCertificate'), 16);
  let at = 0;
  if (tbs[0]?.tag === context(0, true)) {
    if (smallInteger(onlyChild(tbs[0]), 'certificate version') !== 2) throw new TokenError('only X.509 v3 certificates are read');
    at = 1;
  } else {
    throw new TokenError('only X.509 v3 certificates are read');
  }
  const serial = integerOctets(tbs[at], 'serialNumber');
  const tbsAlg = expectTag(tbs[at + 1], TAG.sequence, 'tbs signature algorithm');
  const outerAlg = expectTag(top[1], TAG.sequence, 'signature algorithm');
  if (!equalBytes(tbsAlg.raw, outerAlg.raw)) throw new TokenError('the signature algorithms of a certificate differ');
  const sigAlg = oidOf(children(tbsAlg, 2)[0], 'certificate signature algorithm');
  const issuer = expectTag(tbs[at + 2], TAG.sequence, 'issuer').raw;
  const validity = children(expectTag(tbs[at + 3], TAG.sequence, 'validity'), 2);
  const notBefore = timeOf(validity[0], 'notBefore', false);
  const notAfter = timeOf(validity[1], 'notAfter', false);
  const subject = expectTag(tbs[at + 4], TAG.sequence, 'subject').raw;
  expectTag(tbs[at + 5], TAG.sequence, 'subjectPublicKeyInfo');
  let extensions: Der | undefined;
  for (const item of tbs.slice(at + 6)) {
    if (item.tag === context(3, true)) extensions = item;
    else if (item.tag !== context(1, false) && item.tag !== context(2, false)) throw new TokenError('unexpected element in a certificate');
  }

  const node = new X509Certificate(Buffer.from(raw));
  // The names and dates above are read from the same DER that the library checks; they must
  // agree with the library's reading.
  if (node.validFromDate.getTime() !== notBefore || node.validToDate.getTime() !== notAfter) {
    throw new TokenError('the certificate validity is read differently by the crypto library');
  }

  let ski: Uint8Array | undefined;
  let ca = false;
  let pathLen: number | undefined;
  let keyUsage: number | undefined;
  let eku: Cert['eku'];
  const seen = new Set<string>();
  if (extensions) {
    for (const extension of children(onlyChild(extensions), 64)) {
      const parts = children(expectTag(extension, TAG.sequence, 'extension'), 3);
      const id = oidOf(parts[0], 'extension id');
      if (seen.has(id)) throw new TokenError('a certificate repeats an extension');
      seen.add(id);
      const critical = parts.length === 3 ? booleanOf(parts[1], 'extension critical') : false;
      const value = expectTag(parts[parts.length - 1], TAG.octetString, 'extension value').body;
      if (critical && !KNOWN_CRITICAL.has(id)) throw new TokenError(`a certificate has the critical extension ${id}, which is not processed`);
      if (id === OID.basicConstraints) {
        const items = children(expectTag(parseDer(value), TAG.sequence, 'basicConstraints'), 2);
        let index = 0;
        if (items[0]?.tag === TAG.boolean) {
          ca = booleanOf(items[0], 'cA');
          index = 1;
        }
        if (items[index]) pathLen = smallInteger(items[index], 'pathLenConstraint');
      } else if (id === OID.keyUsage) {
        const bits = expectTag(parseDer(value), TAG.bitString, 'keyUsage').body;
        if (bits.length < 2) throw new TokenError('empty key usage');
        const unused = bits[0]!;
        // DER: no more than 7 unused bits, and they are zero.
        if (unused > 7 || (bits[bits.length - 1]! & ((1 << unused) - 1)) !== 0) throw new TokenError('the key usage has a padding bit set');
        keyUsage = bits[1];
      } else if (id === OID.extKeyUsage) {
        const oids = children(expectTag(parseDer(value), TAG.sequence, 'extKeyUsage'), 16).map((item) => oidOf(item, 'key purpose'));
        eku = { critical, oids };
      } else if (id === OID.subjectKeyId) {
        ski = expectTag(parseDer(value), TAG.octetString, 'subjectKeyIdentifier').body;
      }
    }
  }
  if (node.ca !== ca) throw new TokenError('the basic constraints are read differently by the crypto library');
  const key = node.publicKey;
  return {
    id: createHash('sha256').update(raw).digest('hex'),
    raw,
    node,
    key,
    issuer,
    subject,
    selfIssued: equalBytes(issuer, subject),
    serial,
    notBefore,
    notAfter,
    sigAlg,
    ...(ski ? { ski } : {}),
    ca,
    ...(pathLen !== undefined ? { pathLen } : {}),
    ...(keyUsage !== undefined ? { keyUsage } : {}),
    ...(eku ? { eku } : {}),
  };
}

/** Why a key may not be relied on, or undefined. */
function keyProblem(key: KeyObject): string | undefined {
  const type = key.asymmetricKeyType;
  if (type === 'rsa') {
    const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) return `an RSA key of ${bits} bits`;
    // As for a JWK (jws.ts): the cost of verifying grows with the size of e.
    const e = key.asymmetricKeyDetails?.publicExponent;
    return e !== undefined && e % 2n === 1n && e > 65536n && e < 2147483648n ? undefined : 'an RSA key whose public exponent is not an odd value between 2^16 and 2^31';
  }
  if (type === 'ec') {
    const curve = key.asymmetricKeyDetails?.namedCurve;
    return curve !== undefined && EC_CURVES.has(curve) ? undefined : `an EC key on ${curve ?? 'an unknown curve'}`;
  }
  if (type === 'ed25519' || type === 'ml-dsa-44' || type === 'ml-dsa-65' || type === 'ml-dsa-87') return undefined;
  return `a key of type ${type ?? 'unknown'}`;
}

/**
 * The certificates, trusted or in the token, that the signer identifier fits. A subject key
 * identifier names a key, so it fits both the old and the renewed certificate of one.
 */
function signerCandidates(sid: Der | undefined, version: number, certs: readonly Cert[], trust: TimestampTrust): readonly Cert[] {
  if (!sid) throw new TokenError('SignerInfo has no signer identifier');
  const pool = [...trust.anchors.values(), ...certs];
  let found: readonly Cert[];
  if (sid.tag === TAG.sequence) {
    if (version !== 1) throw new TokenError('SignerInfo version does not fit its identifier');
    const parts = children(sid, 2);
    const issuer = expectTag(parts[0], TAG.sequence, 'sid issuer').raw;
    const serial = integerOctets(parts[1], 'sid serial');
    found = pool.filter((cert) => equalBytes(cert.issuer, issuer) && equalBytes(cert.serial, serial));
  } else if (sid.tag === context(0, false)) {
    if (version !== 3) throw new TokenError('SignerInfo version does not fit its identifier');
    found = pool.filter((cert) => cert.ski !== undefined && equalBytes(cert.ski, sid.body));
  } else {
    throw new TokenError('SignerInfo identifier is of an unknown kind');
  }
  if (found.length === 0) throw new TokenError('the signer certificate is neither in the token nor trusted');
  return found;
}

/** The candidate that the signing certificate attribute holds the hash of. */
function signerAmong(candidates: readonly Cert[], attribute: Der): Cert {
  let problem: unknown;
  for (const cert of candidates) {
    try {
      checkSigningCertificate(attribute, cert);
      return cert;
    } catch (error) {
      problem ??= error;
    }
  }
  throw problem;
}

const KEY_USAGE_DIGITAL_SIGNATURE = 0x80;
const KEY_USAGE_NON_REPUDIATION = 0x40;
const KEY_USAGE_KEY_CERT_SIGN = 0x04;

function checkTimeStampingCertificate(cert: Cert, genTime: number): void {
  const { eku } = cert;
  if (!eku || !eku.critical || eku.oids.length !== 1 || eku.oids[0] !== OID.timeStamping) {
    throw new TokenError('the signer certificate must have a critical extended key usage of id-kp-timeStamping alone');
  }
  if (cert.keyUsage !== undefined && (cert.keyUsage & (KEY_USAGE_DIGITAL_SIGNATURE | KEY_USAGE_NON_REPUDIATION)) === 0) {
    throw new TokenError('the signer certificate key usage allows no signing');
  }
  const problem = keyProblem(cert.key);
  if (problem) throw new TokenError(`the signer certificate has ${problem}`);
  if (genTime < cert.notBefore || genTime > cert.notAfter) throw new TokenError('the signer certificate was not valid at genTime');
}

/**
 * The chain from `signer` to a trusted certificate, signer first and anchor last, each
 * certificate valid at `genTime` and each issuer a CA that may sign certificates.
 */
function buildPath(signer: Cert, certs: readonly Cert[], trust: TimestampTrust, genTime: number): Cert[] {
  const budget = { left: LIMITS.timestampChainChecksPerToken };
  const anchors = [...trust.anchors.values()];
  const links = certs.filter((cert) => !trust.anchors.has(cert.id));
  let tooLong = false;
  const extend = (path: Cert[]): Cert[] | undefined => {
    const current = path[path.length - 1]!;
    if (trust.anchors.has(current.id)) return path;
    if (path.length >= MAX_CHAIN) return undefined;
    for (const candidate of [...anchors, ...links]) {
      if (path.some((cert) => cert.id === candidate.id)) continue;
      if (!equalBytes(candidate.subject, current.issuer)) continue;
      if (genTime < candidate.notBefore || genTime > candidate.notAfter) continue;
      if (!candidate.ca || (candidate.keyUsage !== undefined && (candidate.keyUsage & KEY_USAGE_KEY_CERT_SIGN) === 0)) continue;
      if (!issuedBy(current, candidate, trust, budget)) continue;
      // pathLenConstraint: the CA certificates below this one, between it and the signer, without
      // the self-issued ones (RFC 5280 §4.2.1.9), such as those of a key change. Another chain may
      // keep to it where this one does not.
      const below = path.slice(1).filter((cert) => !cert.selfIssued).length;
      if (candidate.pathLen !== undefined && below > candidate.pathLen) {
        tooLong = true;
        continue;
      }
      const done = extend([...path, candidate]);
      if (done) return done;
    }
    return undefined;
  };
  const path = extend([signer]);
  if (path) return path;
  throw new TokenError(
    tooLong
      ? 'the chain is longer than a path length constraint allows'
      : 'the signer certificate does not chain to a trusted certificate valid at genTime',
  );
}

/** Whether `issuer`'s key signed `child`, with a signature algorithm and key this check relies on. */
function issuedBy(child: Cert, issuer: Cert, trust: TimestampTrust, budget: { left: number }): boolean {
  const cacheKey = `${child.id}:${issuer.id}`;
  const known = trust.issued.get(cacheKey);
  if (known !== undefined) return known;
  if (budget.left <= 0 || trust.checks.left <= 0) throw new TokenError('too many candidate certificates for the chain');
  budget.left -= 1;
  trust.checks.left -= 1;
  let ok = false;
  const alg = SIG_ALGS[child.sigAlg];
  if (alg && keyProblem(issuer.key) === undefined && issuer.key.asymmetricKeyType === alg.keyType && curveFits(alg, issuer.key)) {
    try {
      ok = child.node.verify(issuer.key);
    } catch {
      ok = false;
    }
  }
  trust.issued.set(cacheKey, ok);
  return ok;
}

/** An ECDSA signature goes with the hash of its curve (P-256 and SHA-256, ...); other kinds fit. */
function curveFits(alg: SigAlg, key: KeyObject): boolean {
  if (alg.kind !== 'ec') return true;
  const curve = key.asymmetricKeyDetails?.namedCurve;
  return curve !== undefined && EC_HASH[curve] === alg.hash;
}

function verifySignature(alg: SigAlg, key: KeyObject, data: Uint8Array, signature: Uint8Array): boolean {
  if (key.asymmetricKeyType !== alg.keyType || !curveFits(alg, key)) return false;
  try {
    switch (alg.kind) {
      case 'rsa':
        return cryptoVerify(alg.hash!, data, { key, padding: constants.RSA_PKCS1_PADDING }, signature);
      case 'ec':
        return cryptoVerify(alg.hash!, data, key, signature);
      default:
        return cryptoVerify(null, data, key, signature);
    }
  } catch {
    return false;
  }
}
