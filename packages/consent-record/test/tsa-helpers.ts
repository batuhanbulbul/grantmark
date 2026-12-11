/**
 * Test-side tools for RFC 3161 time-stamp tokens (spec/README.md, "Signing statements",
 * verifier step 5): the test PKI of fixtures/tsa, a small DER writer and reader, and a builder
 * of TimeStampTokens with options to break each thing a verifier must check. It follows
 * RFC 3161, RFC 5652 (CMS SignedData), RFC 5816 (ESSCertIDv2), RFC 8419 (Ed25519) and RFC 9882
 * (ML-DSA) directly and signs with node:crypto, so the tests build their tokens without the
 * verifier under test.
 */
import { constants, createHash, createPrivateKey, createPublicKey, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { attest, digest, rechain, signaturesOf, type ConsentRecord } from './helpers';

// ---------------------------------------------------------------------------------------
// The test PKI (fixtures/tsa, made by make-pki.sh; see its NOTICE)

export const TSA_FIXTURES_URL = new URL('fixtures/tsa/', import.meta.url);

export function fixtureText(file: string): string {
  return readFileSync(new URL(file, TSA_FIXTURES_URL), 'utf8');
}

/** The DER of the fixture certificate `NAME.crt`. */
export function certificate(name: string): Buffer {
  return new X509Certificate(fixtureText(`${name}.crt`)).raw;
}

/** Fixture certificates as `Resolvers.timestampTrust` takes them: standard base64 DER. */
export function trust(...names: readonly string[]): string[] {
  return names.map((name) => certificate(name).toString('base64'));
}

/** The private key of the fixture `NAME.p8` (PKCS #8, PEM). */
export function privateKey(name: string): KeyObject {
  return createPrivateKey(fixtureText(`${name}.p8`));
}

/**
 * The subject of a fixture certificate as `VerifiedTimestamp.tsa` reads it: its RDNs in the
 * order of the certificate, `TYPE=value`, joined by `, ` (Node's own rendering of the name).
 */
export function subjectOf(name: string): string {
  return subjectOfCertificate(certificate(name));
}

/** As `subjectOf`, of a certificate's DER. */
export function subjectOfCertificate(cert: Buffer): string {
  return new X509Certificate(cert).subject.split('\n').join(', ');
}

/** A time-stamping authority: its certificate and key, and the certificates between it and its root. */
export interface Tsa {
  readonly name: string;
  readonly cert: Buffer;
  readonly key: KeyObject;
  /** Certificates a token carries after the TSA's own, by default: its intermediates. */
  readonly chain: readonly Buffer[];
}

export function tsa(name: string, chain: readonly string[] = []): Tsa {
  return { name, cert: certificate(name), key: privateKey(name), chain: chain.map(certificate) };
}

// ---------------------------------------------------------------------------------------
// DER writer (X.690)

function lengthOctets(length: number): Buffer {
  if (length < 0x80) return Buffer.from([length]);
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) bytes.unshift(rest % 256);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** One element: a one-octet tag, the minimal definite length, the content. */
export function tlv(tag: number, ...content: readonly Uint8Array[]): Buffer {
  const body = Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), lengthOctets(body.length), body]);
}

export function sequence(...elements: readonly Uint8Array[]): Buffer {
  return tlv(0x30, ...elements);
}

/**
 * DER order of the elements of a SET OF: ascending as octet strings, the shorter padded with
 * zero octets at its end (X.690 11.6).
 */
export function derOrder(elements: readonly Uint8Array[]): Uint8Array[] {
  return [...elements].sort((a, b) => {
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const x = a[i] ?? 0;
      const y = b[i] ?? 0;
      if (x !== y) return x - y;
    }
    return a.length - b.length;
  });
}

export function setOf(...elements: readonly Uint8Array[]): Buffer {
  return tlv(0x31, ...derOrder(elements));
}

function base128(arc: bigint): number[] {
  const out = [Number(arc & 0x7fn)];
  for (let rest = arc >> 7n; rest > 0n; rest >>= 7n) out.unshift(Number(rest & 0x7fn) | 0x80);
  return out;
}

export function objectIdentifier(dotted: string): Buffer {
  const arcs = dotted.split('.').map((arc) => BigInt(arc));
  const [first, second, ...rest] = arcs;
  if (first === undefined || second === undefined) throw new Error(`not an OID: ${dotted}`);
  const body = [first * 40n + second, ...rest].flatMap(base128);
  return tlv(0x06, Buffer.from(body));
}

/** The content octets of a non-negative INTEGER, minimal two's complement. */
export function integerContent(value: bigint): Buffer {
  if (value < 0n) throw new Error('negative INTEGER');
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  const bytes = Buffer.from(hex, 'hex');
  return bytes[0]! & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes;
}

export function integer(value: bigint): Buffer {
  return tlv(0x02, integerContent(value));
}

export function octetString(content: Uint8Array): Buffer {
  return tlv(0x04, content);
}

export const NULL = Buffer.from([0x05, 0x00]);

export function boolean(value: boolean): Buffer {
  return tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

/** GeneralizedTime with `text` as it is written, e.g. `20261027120005.25Z`; not checked. */
export function generalizedTime(text: string): Buffer {
  return tlv(0x18, Buffer.from(text, 'latin1'));
}

export function utcTime(text: string): Buffer {
  return tlv(0x17, Buffer.from(text, 'latin1'));
}

/** A context-specific constructed element `[n]`: EXPLICIT, or IMPLICIT over a constructed type. */
export function contextConstructed(n: number, ...content: readonly Uint8Array[]): Buffer {
  return tlv(0xa0 | n, ...content);
}

export function algorithmIdentifier(oid: string, nullParameters = false): Buffer {
  return sequence(objectIdentifier(oid), ...(nullParameters ? [NULL] : []));
}

/** An X.509 extension (RFC 5280 4.1): `critical` written only when true (DER omits a DEFAULT). */
export function extension(oid: string, critical: boolean, value: Uint8Array): Buffer {
  return sequence(objectIdentifier(oid), ...(critical ? [boolean(true)] : []), octetString(value));
}

// ---------------------------------------------------------------------------------------
// DER reader: just enough to take a certificate apart

export interface DerNode {
  readonly tag: number;
  readonly start: number;
  readonly contentStart: number;
  readonly end: number;
}

/** The element at `offset`: one-octet tags, definite lengths only. Throws on anything else. */
export function readDer(bytes: Uint8Array, offset = 0): DerNode {
  const tag = bytes[offset];
  let first = bytes[offset + 1];
  if (tag === undefined || first === undefined) throw new Error('DER element cut short');
  let p = offset + 2;
  let length = first;
  if (first & 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4) throw new Error('unsupported DER length');
    length = 0;
    for (let i = 0; i < count; i++) {
      first = bytes[p++];
      if (first === undefined) throw new Error('DER length cut short');
      length = length * 256 + first;
    }
  }
  if (p + length > bytes.length) throw new Error('DER content cut short');
  return { tag, start: offset, contentStart: p, end: p + length };
}

export function childrenOf(bytes: Uint8Array, node: DerNode): DerNode[] {
  const children: DerNode[] = [];
  for (let p = node.contentStart; p < node.end; ) {
    const child = readDer(bytes, p);
    children.push(child);
    p = child.end;
  }
  return children;
}

function slice(bytes: Uint8Array, node: DerNode): Buffer {
  return Buffer.from(bytes.subarray(node.start, node.end));
}

export interface CertificateParts {
  /** The serialNumber INTEGER, tag and length included. */
  readonly serial: Buffer;
  /** The issuer Name, tag and length included. */
  readonly issuer: Buffer;
  readonly subject: Buffer;
  /** The subjectPublicKeyInfo, tag and length included. */
  readonly spki: Buffer;
}

export function certificateParts(cert: Uint8Array): CertificateParts {
  const [tbs] = childrenOf(cert, readDer(cert));
  if (tbs === undefined) throw new Error('certificate without tbsCertificate');
  const fields = childrenOf(cert, tbs);
  const at = fields[0]?.tag === 0xa0 ? 1 : 0;
  const serial = fields[at];
  const issuer = fields[at + 2];
  const subject = fields[at + 4];
  const spki = fields[at + 5];
  if (serial === undefined || issuer === undefined || subject === undefined || spki === undefined) throw new Error('short tbsCertificate');
  return { serial: slice(cert, serial), issuer: slice(cert, issuer), subject: slice(cert, subject), spki: slice(cert, spki) };
}

// ---------------------------------------------------------------------------------------
// Object identifiers

export const OID = {
  signedData: '1.2.840.113549.1.7.2',
  data: '1.2.840.113549.1.7.1',
  tstInfo: '1.2.840.113549.1.9.16.1.4',
  contentType: '1.2.840.113549.1.9.3',
  messageDigest: '1.2.840.113549.1.9.4',
  signingTime: '1.2.840.113549.1.9.5',
  signingCertificateV2: '1.2.840.113549.1.9.16.2.47',
  sha1: '1.3.14.3.2.26',
  sha256: '2.16.840.1.101.3.4.2.1',
  sha384: '2.16.840.1.101.3.4.2.2',
  sha512: '2.16.840.1.101.3.4.2.3',
  rsaEncryption: '1.2.840.113549.1.1.1',
  sha1WithRSAEncryption: '1.2.840.113549.1.1.5',
  sha256WithRSAEncryption: '1.2.840.113549.1.1.11',
  sha384WithRSAEncryption: '1.2.840.113549.1.1.12',
  sha512WithRSAEncryption: '1.2.840.113549.1.1.13',
  rsassaPss: '1.2.840.113549.1.1.10',
  mgf1: '1.2.840.113549.1.1.8',
  ecdsaWithSha1: '1.2.840.10045.4.1',
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  ecdsaWithSha384: '1.2.840.10045.4.3.3',
  ecdsaWithSha512: '1.2.840.10045.4.3.4',
  ed25519: '1.3.101.112',
  mlDsa44: '2.16.840.1.101.3.4.3.17',
  mlDsa65: '2.16.840.1.101.3.4.3.18',
  mlDsa87: '2.16.840.1.101.3.4.3.19',
  timeStamping: '1.3.6.1.5.5.7.3.8',
  serverAuth: '1.3.6.1.5.5.7.3.1',
  commonName: '2.5.4.3',
  organizationName: '2.5.4.10',
  basicConstraints: '2.5.29.19',
  keyUsage: '2.5.29.15',
  extKeyUsage: '2.5.29.37',
  subjectKeyIdentifier: '2.5.29.14',
  authorityKeyIdentifier: '2.5.29.35',
  certificatePolicies: '2.5.29.32',
  subjectAltName: '2.5.29.17',
  crlDistributionPoints: '2.5.29.31',
  nameConstraints: '2.5.29.30',
  authorityInfoAccess: '1.3.6.1.5.5.7.1.1',
} as const;

export type Hash = 'sha1' | 'sha256' | 'sha384' | 'sha512';

// ---------------------------------------------------------------------------------------
// The token builder

/** The signature algorithms of `VerifiedTimestamp.alg`. */
export type TokenAlg =
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'ES256'
  | 'ES384'
  | 'ES512'
  | 'Ed25519'
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87';

interface AlgSpec {
  /** The SignerInfo's digestAlgorithm: the message digest's hash, and RSA's and ECDSA's. */
  readonly hash: Hash;
  readonly signatureOid: string;
  /** RFC 4055 2.1: the PKCS #1 v1.5 identifiers carry NULL parameters; the others none. */
  readonly nullParameters: boolean;
  readonly sign: (input: Buffer, key: KeyObject) => Buffer;
}

const pkcs1 = (hash: Hash) => (input: Buffer, key: KeyObject) => sign(hash, input, { key, padding: constants.RSA_PKCS1_PADDING });
// ECDSA signatures are DER Ecdsa-Sig-Value (RFC 5753 7.2), node's default encoding.
const ecdsa = (hash: Hash) => (input: Buffer, key: KeyObject) => sign(hash, input, key);
// Ed25519 (RFC 8419) and ML-DSA (RFC 9882, empty context) sign the input itself.
const pure = (input: Buffer, key: KeyObject) => sign(null, input, key);

const ALGS: Readonly<Record<TokenAlg, AlgSpec>> = {
  RS256: { hash: 'sha256', signatureOid: OID.sha256WithRSAEncryption, nullParameters: true, sign: pkcs1('sha256') },
  RS384: { hash: 'sha384', signatureOid: OID.sha384WithRSAEncryption, nullParameters: true, sign: pkcs1('sha384') },
  RS512: { hash: 'sha512', signatureOid: OID.sha512WithRSAEncryption, nullParameters: true, sign: pkcs1('sha512') },
  ES256: { hash: 'sha256', signatureOid: OID.ecdsaWithSha256, nullParameters: false, sign: ecdsa('sha256') },
  ES384: { hash: 'sha384', signatureOid: OID.ecdsaWithSha384, nullParameters: false, sign: ecdsa('sha384') },
  ES512: { hash: 'sha512', signatureOid: OID.ecdsaWithSha512, nullParameters: false, sign: ecdsa('sha512') },
  Ed25519: { hash: 'sha512', signatureOid: OID.ed25519, nullParameters: false, sign: pure },
  'ML-DSA-44': { hash: 'sha512', signatureOid: OID.mlDsa44, nullParameters: false, sign: pure },
  'ML-DSA-65': { hash: 'sha512', signatureOid: OID.mlDsa65, nullParameters: false, sign: pure },
  'ML-DSA-87': { hash: 'sha512', signatureOid: OID.mlDsa87, nullParameters: false, sign: pure },
};

/** ECDSA counts only with the hash of its curve (spec/README.md, verifier step 5). */
const CURVE_ALGS: Readonly<Record<string, TokenAlg>> = { prime256v1: 'ES256', secp384r1: 'ES384', secp521r1: 'ES512' };

/** The algorithm a key signs with by default: SHA-256 for RSA, the hash of its curve for ECDSA. */
export function defaultAlg(key: KeyObject): TokenAlg {
  switch (key.asymmetricKeyType) {
    case 'rsa':
      return 'RS256';
    case 'ec': {
      const alg = CURVE_ALGS[key.asymmetricKeyDetails?.namedCurve ?? ''];
      if (alg === undefined) throw new Error(`no token algorithm for curve ${key.asymmetricKeyDetails?.namedCurve}`);
      return alg;
    }
    case 'ed25519':
      return 'Ed25519';
    case 'ml-dsa-44':
      return 'ML-DSA-44';
    case 'ml-dsa-65':
      return 'ML-DSA-65';
    case 'ml-dsa-87':
      return 'ML-DSA-87';
    default:
      throw new Error(`no token algorithm for a ${key.asymmetricKeyType} key`);
  }
}

/** genTime of a token unless a test sets one: 2026-10-27T12:00:05Z. */
export const DEFAULT_GEN_TIME = '20261027120005Z';
/** TSA policy of a token unless a test sets one (under the example arc 2.999). */
export const DEFAULT_POLICY = '2.999.2.1';

/** The signing certificate attribute (RFC 5816 SigningCertificateV2 with one ESSCertIDv2). */
export interface SigningCertificateOptions {
  /** The certificate it names; by default the TSA's. */
  readonly of?: Buffer;
  /** Hash of `certHash`; SHA-256 (the DEFAULT, so not written) unless set. */
  readonly hash?: Hash;
  /** `certHash` itself, in place of the hash of the certificate. */
  readonly certHash?: Uint8Array;
  /** `issuerSerial`: written by default; `false` leaves it out; parts replace those of the certificate. */
  readonly issuerSerial?: false | { readonly issuer?: Buffer; readonly serial?: Buffer };
  /** An element after `issuerSerial`. */
  readonly trailer?: Buffer;
}

/** Another signature in place of the TSA's own (an unsupported algorithm). */
export interface SignatureOverride {
  readonly algorithmIdentifier: Buffer;
  readonly digest: Hash;
  readonly sign: (input: Buffer, key: KeyObject) => Buffer;
}

/** Ways to break a token, each one thing a verifier must check. None is set by default. */
export interface Mutations {
  /** The imprint's hash algorithm, applied to the signature octets. */
  readonly imprintHash?: Hash;
  /** NULL parameters in the imprint's AlgorithmIdentifier (allowed for SHA-2, RFC 5754). */
  readonly imprintNullParameters?: boolean;
  /** The imprint's hashedMessage in place of the hash of the signature octets. */
  readonly hashedMessage?: Uint8Array;
  /** The content octets of TSTInfo's serialNumber INTEGER, written as they are. */
  readonly serialNumberContent?: Buffer;
  /** encapContentInfo's eContentType (dotted, or an OID element); the content type attribute follows it unless set. */
  readonly eContentType?: string | Buffer;
  /** No eContent: a detached signature. */
  readonly detached?: boolean;
  /** eContent as a constructed OCTET STRING of two parts (BER, not DER). */
  readonly constructedEContent?: boolean;
  /** The content type attribute's value; `null` leaves the attribute out. */
  readonly contentTypeAttribute?: string | Buffer | null;
  /** The message digest attribute's value; `null` leaves the attribute out. */
  readonly messageDigest?: Uint8Array | null;
  /** The signing certificate attribute; `null` leaves it out. */
  readonly signingCertificate?: SigningCertificateOptions | null;
  /** No signed attributes: the signature covers the TSTInfo itself. */
  readonly noSignedAttributes?: boolean;
  /** Signed attributes not in DER order (signed as they are written). */
  readonly unsortedAttributes?: boolean;
  /** Certificates not in DER order. */
  readonly unsortedCertificates?: boolean;
  /** The SignerInfo's digestAlgorithm, and the message digest's hash. */
  readonly digestAlgorithm?: Hash;
  readonly signature?: SignatureOverride;
  /** A key that signs in place of the TSA's. */
  readonly signingKey?: KeyObject;
  /** One bit of the signature flipped. */
  readonly corruptSignature?: boolean;
  /** The serialNumber INTEGER of the SignerInfo's issuerAndSerialNumber, tag included. */
  readonly sidSerial?: Buffer;
  /** The signer identifier is the subject key identifier [0] of the TSA's key, so the SignerInfo is version 3. */
  readonly sidKeyIdentifier?: boolean;
  /** Elements after TSTInfo's optional ones, written as they are. */
  readonly tstInfoTrailer?: readonly Buffer[];
  /** A second SignerInfo, by this TSA (its certificate is added). */
  readonly secondSigner?: Tsa;
  /** No SignerInfo at all. */
  readonly noSigner?: boolean;
  /** SignedData's version in place of 3. */
  readonly signedDataVersion?: bigint;
  /** An element after the SignerInfo's signature (and after its unsigned attributes, if any). */
  readonly signerInfoTrailer?: Buffer;
}

export interface TokenOptions {
  readonly tsa: Tsa;
  /** By default `defaultAlg(tsa.key)`. */
  readonly alg?: TokenAlg;
  /** The `certificates` field; by default the TSA's and its chain. Empty leaves the field out. */
  readonly certificates?: readonly Buffer[];
  /** genTime as written (`YYYYMMDDhhmmss[.f]Z`); `DEFAULT_GEN_TIME` by default. */
  readonly genTime?: string;
  /** The TSA policy: dotted, or an OID element written as it is. */
  readonly policy?: string | Buffer;
  readonly serialNumber?: bigint;
  readonly accuracy?: { readonly seconds?: number; readonly millis?: number; readonly micros?: number };
  readonly ordering?: boolean;
  readonly nonce?: bigint;
  /** TSTInfo's `tsa`: a directoryName with this Name (DER). */
  readonly tsaName?: Buffer;
  /** TSTInfo's `tsa` as this GeneralName element, written as it is (in place of `tsaName`). */
  readonly tsaGeneralName?: Buffer;
  /** TSTInfo's extensions (each an `extension(...)`). */
  readonly extensions?: readonly Buffer[];
  /** A signing time attribute with this UTCTime text, as OpenSSL adds one. */
  readonly signingTime?: string;
  /** rsaEncryption as the RSA signature algorithm, as OpenSSL writes it (RFC 3370 3.2). */
  readonly rsaEncryptionIdentifier?: boolean;
  /** NULL parameters in the digest AlgorithmIdentifiers, as OpenSSL writes them. */
  readonly digestNullParameters?: boolean;
  /** The SignerInfo's unsignedAttrs [1] (each an attribute), which the signature does not cover. */
  readonly unsignedAttributes?: readonly Buffer[];
  readonly mutate?: Mutations;
}

/** An OID element: `objectIdentifier` of a dotted OID, or the element itself. */
function oidOf(oid: string | Buffer): Buffer {
  return typeof oid === 'string' ? objectIdentifier(oid) : oid;
}

export function attribute(type: string, ...values: readonly Buffer[]): Buffer {
  return sequence(objectIdentifier(type), setOf(...values));
}

function accuracyOf(accuracy: NonNullable<TokenOptions['accuracy']>): Buffer {
  return sequence(
    ...(accuracy.seconds === undefined ? [] : [integer(BigInt(accuracy.seconds))]),
    ...(accuracy.millis === undefined ? [] : [tlv(0x80, integerContent(BigInt(accuracy.millis)))]),
    ...(accuracy.micros === undefined ? [] : [tlv(0x81, integerContent(BigInt(accuracy.micros)))]),
  );
}

/** TSTInfo (RFC 3161 2.4.2) over `signatureOctets`. */
function tstInfoOf(signatureOctets: Uint8Array, options: TokenOptions): Buffer {
  const m = options.mutate ?? {};
  const imprintHash = m.imprintHash ?? 'sha256';
  const hashedMessage = m.hashedMessage ?? createHash(imprintHash).update(signatureOctets).digest();
  return sequence(
    integer(1n),
    oidOf(options.policy ?? DEFAULT_POLICY),
    sequence(algorithmIdentifier(OID[imprintHash], m.imprintNullParameters ?? false), octetString(hashedMessage)),
    m.serialNumberContent === undefined ? integer(options.serialNumber ?? 42n) : tlv(0x02, m.serialNumberContent),
    generalizedTime(options.genTime ?? DEFAULT_GEN_TIME),
    ...(options.accuracy === undefined ? [] : [accuracyOf(options.accuracy)]),
    // DER leaves out `ordering` when it has its DEFAULT, FALSE.
    ...(options.ordering === true ? [boolean(true)] : []),
    ...(options.nonce === undefined ? [] : [integer(options.nonce)]),
    // [0] GeneralName is EXPLICIT (GeneralName is a CHOICE), directoryName [4] too (Name is one).
    ...(options.tsaGeneralName !== undefined
      ? [contextConstructed(0, options.tsaGeneralName)]
      : options.tsaName === undefined
        ? []
        : [contextConstructed(0, contextConstructed(4, options.tsaName))]),
    ...(options.extensions === undefined ? [] : [contextConstructed(1, ...options.extensions)]),
    ...(m.tstInfoTrailer ?? []),
  );
}

function signingCertificateV2(tsaCert: Buffer, options: SigningCertificateOptions): Buffer {
  const cert = options.of ?? tsaCert;
  const hash = options.hash ?? 'sha256';
  const parts = certificateParts(cert);
  const issuerSerial =
    options.issuerSerial === false
      ? []
      : [
          sequence(
            sequence(contextConstructed(4, options.issuerSerial?.issuer ?? parts.issuer)),
            options.issuerSerial?.serial ?? parts.serial,
          ),
        ];
  const essCertIdV2 = sequence(
    // hashAlgorithm DEFAULT id-sha256: DER leaves it out then.
    ...(hash === 'sha256' ? [] : [algorithmIdentifier(OID[hash])]),
    octetString(options.certHash ?? createHash(hash).update(cert).digest()),
    ...issuerSerial,
    ...(options.trailer === undefined ? [] : [options.trailer]),
  );
  return attribute(OID.signingCertificateV2, sequence(sequence(essCertIdV2)));
}

/** One SignerInfo (RFC 5652 5.3), version 1 with issuerAndSerialNumber unless `sidKeyIdentifier` is set. */
function signerInfoOf(signer: Tsa, alg: TokenAlg, tstInfo: Buffer, eContentType: string | Buffer, options: TokenOptions, m: Mutations): Buffer {
  const spec = ALGS[alg];
  const digestHash = m.signature?.digest ?? m.digestAlgorithm ?? spec.hash;
  const parts = certificateParts(signer.cert);
  const attributes: Buffer[] = [];
  const contentType = m.contentTypeAttribute === undefined ? eContentType : m.contentTypeAttribute;
  if (contentType !== null) attributes.push(attribute(OID.contentType, oidOf(contentType)));
  if (options.signingTime !== undefined) attributes.push(attribute(OID.signingTime, utcTime(options.signingTime)));
  const messageDigest = m.messageDigest === undefined ? createHash(digestHash).update(tstInfo).digest() : m.messageDigest;
  if (messageDigest !== null) attributes.push(attribute(OID.messageDigest, octetString(messageDigest)));
  if (m.signingCertificate !== null) attributes.push(signingCertificateV2(signer.cert, m.signingCertificate ?? {}));
  const sorted = derOrder(attributes);
  const written = Buffer.concat(m.unsortedAttributes === true ? [...sorted].reverse() : sorted);
  // RFC 5652 5.4: the signature covers the DER of the attributes with the SET OF tag, not [0].
  const signedInput = m.noSignedAttributes === true ? tstInfo : tlv(0x31, written);

  let signature = (m.signature?.sign ?? spec.sign)(signedInput, m.signingKey ?? signer.key);
  if (m.corruptSignature === true) {
    signature = Buffer.from(signature);
    const middle = signature.length >> 1;
    signature[middle] = signature[middle]! ^ 0x01;
  }
  const signatureAlgorithm =
    m.signature?.algorithmIdentifier ??
    (options.rsaEncryptionIdentifier === true && alg.startsWith('RS')
      ? algorithmIdentifier(OID.rsaEncryption, true)
      : algorithmIdentifier(spec.signatureOid, spec.nullParameters));
  return sequence(
    integer(m.sidKeyIdentifier === true ? 3n : 1n),
    m.sidKeyIdentifier === true ? tlv(0x80, keyIdentifier(parts.spki)) : sequence(parts.issuer, m.sidSerial ?? parts.serial),
    algorithmIdentifier(OID[digestHash], options.digestNullParameters ?? false),
    ...(m.noSignedAttributes === true ? [] : [contextConstructed(0, written)]),
    signatureAlgorithm,
    octetString(signature),
    ...(options.unsignedAttributes === undefined ? [] : [tlv(0xa1, ...derOrder(options.unsignedAttributes))]),
    ...(m.signerInfoTrailer === undefined ? [] : [m.signerInfoTrailer]),
  );
}

/**
 * A TimeStampToken (RFC 3161 2.4.2): a ContentInfo of SignedData version 3 whose eContent is a
 * TSTInfo with the message imprint SHA-256 of `signatureOctets`, signed by `options.tsa` with
 * the signed attributes content type, message digest and signing certificate (RFC 5816).
 */
export function makeToken(signatureOctets: Uint8Array, options: TokenOptions): Buffer {
  const m = options.mutate ?? {};
  const alg = options.alg ?? defaultAlg(options.tsa.key);
  const tstInfo = tstInfoOf(signatureOctets, options);
  const eContentType = m.eContentType ?? OID.tstInfo;
  const half = tstInfo.length >> 1;
  const eContent =
    m.constructedEContent === true
      ? tlv(0x24, octetString(tstInfo.subarray(0, half)), octetString(tstInfo.subarray(half)))
      : octetString(tstInfo);
  const encapContentInfo = sequence(oidOf(eContentType), ...(m.detached === true ? [] : [contextConstructed(0, eContent)]));

  const signers: { tsa: Tsa; alg: TokenAlg; m: Mutations }[] = [{ tsa: options.tsa, alg, m }];
  if (m.secondSigner !== undefined) signers.push({ tsa: m.secondSigner, alg: defaultAlg(m.secondSigner.key), m: {} });
  const signerInfos = m.noSigner === true ? [] : signers.map((s) => signerInfoOf(s.tsa, s.alg, tstInfo, eContentType, options, s.m));
  const digestHashes = new Set(signers.map((s) => s.m.signature?.digest ?? s.m.digestAlgorithm ?? ALGS[s.alg].hash));
  const digestAlgorithms = [...digestHashes].map((hash) => algorithmIdentifier(OID[hash], options.digestNullParameters ?? false));

  const certificates = [...(options.certificates ?? [options.tsa.cert, ...options.tsa.chain])];
  if (m.secondSigner !== undefined) certificates.push(m.secondSigner.cert);
  const sortedCertificates = derOrder(certificates);
  const certificateSet = m.unsortedCertificates === true ? [...sortedCertificates].reverse() : sortedCertificates;

  const signedData = sequence(
    integer(m.signedDataVersion ?? 3n),
    setOf(...digestAlgorithms),
    encapContentInfo,
    ...(certificates.length === 0 ? [] : [contextConstructed(0, ...certificateSet)]),
    setOf(...signerInfos),
  );
  return sequence(objectIdentifier(OID.signedData), contextConstructed(0, signedData));
}

// ---------------------------------------------------------------------------------------
// Certificates made by the tests (RFC 5280), for what OpenSSL does not write or for many at once

/** A Name of the test PKI: `O=Grantmark Test PKI`, then `CN=commonName`, UTF8String values. */
export function testName(commonName: string): Buffer {
  const rdn = (type: string, value: string) => setOf(sequence(objectIdentifier(type), tlv(0x0c, Buffer.from(value, 'utf8'))));
  return sequence(rdn(OID.organizationName, 'Grantmark Test PKI'), rdn(OID.commonName, commonName));
}

/** A BIT STRING of `content` whose last `unused` bits are padding, written as they are. */
export function bitString(content: Uint8Array, unused = 0): Buffer {
  return tlv(0x03, Buffer.from([unused]), content);
}

/** Key usage bits (RFC 5280 4.2.1.3). */
export const KEY_USAGE = { digitalSignature: 0, nonRepudiation: 1, keyCertSign: 5, cRLSign: 6 } as const;

/** A key usage BIT STRING in DER: a named bit list without trailing zero bits (X.690 11.2.2). */
export function keyUsageBits(...bits: readonly number[]): Buffer {
  const last = Math.max(...bits);
  const content = Buffer.alloc((last >> 3) + 1);
  for (const bit of bits) content[bit >> 3] = content[bit >> 3]! | (0x80 >> (bit & 7));
  return bitString(content, 7 - (last & 7));
}

export function basicConstraints(ca: boolean, pathLength?: number): Buffer {
  return extension(OID.basicConstraints, true, sequence(...(ca ? [boolean(true)] : []), ...(pathLength === undefined ? [] : [integer(BigInt(pathLength))])));
}

/** A critical key usage extension with this BIT STRING. */
export function keyUsage(bits: Buffer): Buffer {
  return extension(OID.keyUsage, true, bits);
}

export function extendedKeyUsage(critical: boolean, ...purposes: readonly string[]): Buffer {
  return extension(OID.extKeyUsage, critical, sequence(...purposes.map(objectIdentifier)));
}

/** The key identifier of RFC 5280 4.2.1.2 (1): SHA-1 of the subjectPublicKey's bits. */
function keyIdentifier(spki: Buffer): Buffer {
  const [, key] = childrenOf(spki, readDer(spki));
  if (key === undefined) throw new Error('subjectPublicKeyInfo without a key');
  return createHash('sha1').update(spki.subarray(key.contentStart + 1, key.end)).digest();
}

export function subjectKeyIdentifier(spki: Buffer, critical = false): Buffer {
  return extension(OID.subjectKeyIdentifier, critical, octetString(keyIdentifier(spki)));
}

export function authorityKeyIdentifier(issuerSpki: Buffer, critical = false): Buffer {
  return extension(OID.authorityKeyIdentifier, critical, sequence(tlv(0x80, keyIdentifier(issuerSpki))));
}

/** Who signs a certificate: the subject Name, key and subjectPublicKeyInfo of a CA. */
export interface Issuer {
  readonly name: Buffer;
  readonly key: KeyObject;
  readonly spki: Buffer;
}

export function issuerOf(cert: Buffer, key: KeyObject): Issuer {
  const parts = certificateParts(cert);
  return { name: parts.subject, key, spki: parts.spki };
}

/** The issuer of the fixture certificate `NAME.crt` with its key `NAME.p8`. */
export function fixtureIssuer(name: string): Issuer {
  return issuerOf(certificate(name), privateKey(name));
}

export function spkiOf(key: KeyObject): Buffer {
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  return publicKey.export({ type: 'spki', format: 'der' });
}

/** RFC 5280 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050. `time` is `YYYYMMDDhhmmssZ`. */
function certificateTime(time: string): Buffer {
  return Number(time.slice(0, 4)) < 2050 ? utcTime(time.slice(2)) : generalizedTime(time);
}

export interface CertificateOptions {
  readonly subject: Buffer;
  /** The subject's key (its public part is certified), or a subjectPublicKeyInfo written as it is. */
  readonly publicKey: KeyObject | Buffer;
  readonly issuer: Issuer;
  readonly serial: bigint;
  /** `YYYYMMDDhhmmssZ`; by default the validity of fixtures/tsa, 2020 to 2060. */
  readonly notBefore?: string;
  readonly notAfter?: string;
  readonly extensions: readonly Buffer[];
  /** The signature algorithm; by default `defaultAlg(issuer.key)`. */
  readonly alg?: TokenAlg;
  /** Another signature in place of `alg`'s. */
  readonly signature?: Omit<SignatureOverride, 'digest'>;
}

/** An X.509 v3 certificate, signed by `options.issuer`. */
export function makeCertificate(options: CertificateOptions): Buffer {
  const spki = Buffer.isBuffer(options.publicKey) ? options.publicKey : spkiOf(options.publicKey);
  const spec = ALGS[options.alg ?? defaultAlg(options.issuer.key)];
  const signatureAlgorithm = options.signature?.algorithmIdentifier ?? algorithmIdentifier(spec.signatureOid, spec.nullParameters);
  const tbs = sequence(
    contextConstructed(0, integer(2n)),
    integer(options.serial),
    signatureAlgorithm,
    options.issuer.name,
    sequence(certificateTime(options.notBefore ?? '20200101000000Z'), certificateTime(options.notAfter ?? '20600101000000Z')),
    options.subject,
    spki,
    ...(options.extensions.length === 0 ? [] : [contextConstructed(3, sequence(...options.extensions))]),
  );
  const signature = (options.signature?.sign ?? spec.sign)(tbs, options.issuer.key);
  return sequence(tbs, signatureAlgorithm, bitString(signature));
}

/** The extensions of a TSA certificate of make-pki.sh (pki.cnf, section tsa), and `extra`. */
export function tsaExtensions(spki: Buffer, issuer: Issuer, ...extra: readonly Buffer[]): Buffer[] {
  return [
    basicConstraints(false),
    keyUsage(keyUsageBits(KEY_USAGE.digitalSignature, KEY_USAGE.nonRepudiation)),
    extendedKeyUsage(true, OID.timeStamping),
    subjectKeyIdentifier(spki),
    authorityKeyIdentifier(issuer.spki),
    ...extra,
  ];
}

/** The extensions of an intermediate CA (pki.cnf, section sub_ca, by default without a path length), and `extra`. */
export function caExtensions(spki: Buffer, issuer: Issuer, pathLength?: number, ...extra: readonly Buffer[]): Buffer[] {
  return [
    basicConstraints(true, pathLength),
    keyUsage(keyUsageBits(KEY_USAGE.keyCertSign, KEY_USAGE.cRLSign)),
    subjectKeyIdentifier(spki),
    authorityKeyIdentifier(issuer.spki),
    ...extra,
  ];
}

/** Options of `madeTsa` and `madeCa`: those of `makeCertificate`, all optional but the issuer. */
export type MadeOptions = Partial<Omit<CertificateOptions, 'issuer'>> & { readonly issuer: Issuer };

let madeSerial = 0x7000n;

/** A TSA whose certificate the test made: `key` certified by `options.issuer`, by default as make-pki.sh would. */
export function madeTsa(commonName: string, key: KeyObject, options: MadeOptions, chain: readonly Buffer[] = []): Tsa {
  const spki = spkiOf(key);
  const cert = makeCertificate({
    subject: testName(commonName),
    publicKey: key,
    serial: (madeSerial += 1n),
    extensions: tsaExtensions(spki, options.issuer),
    ...options,
  });
  return { name: commonName, cert, key, chain };
}

/** An intermediate CA the test made, as an issuer, with its certificate. */
export function madeCa(commonName: string, key: KeyObject, options: MadeOptions & { readonly pathLength?: number }): Issuer & { readonly cert: Buffer } {
  const spki = spkiOf(key);
  const { pathLength, ...rest } = options;
  const cert = makeCertificate({
    subject: testName(commonName),
    publicKey: key,
    serial: (madeSerial += 1n),
    extensions: caExtensions(spki, options.issuer, pathLength),
    ...rest,
  });
  return { ...issuerOf(cert, key), cert };
}

// ---------------------------------------------------------------------------------------
// Encodings that are not DER, applied to a whole token

/** The outer SEQUENCE with an indefinite length (BER). */
export function withIndefiniteLength(token: Buffer): Buffer {
  const node = readDer(token);
  return Buffer.concat([Buffer.from([token[0]!, 0x80]), token.subarray(node.contentStart, node.end), Buffer.from([0, 0])]);
}

/** The outer SEQUENCE's length in one more octet than it needs (BER). */
export function withLongerLength(token: Buffer): Buffer {
  const node = readDer(token);
  const length = node.end - node.contentStart;
  const minimal = lengthOctets(length);
  const octets = minimal.length === 1 ? [length] : [...minimal.subarray(1)];
  return Buffer.concat([Buffer.from([token[0]!, 0x80 | (octets.length + 1), 0, ...octets]), token.subarray(node.contentStart)]);
}

// ---------------------------------------------------------------------------------------
// Records with tokens

/** The octets of a record signature: the base64url part of `value` after `..`. */
export function signatureOctets(signature: { readonly value: string }): Buffer {
  return Buffer.from(signature.value.slice(signature.value.indexOf('..') + 2), 'base64url');
}

/**
 * Puts a token made by `tokens.get(at)` on each signature at `at`, then seals the record again:
 * the `ref_digest` of every version event (R9), the event chain (R8) and the attestation (R20).
 * A token on an agreement or event signature changes what those digests cover; a token on the
 * attestation does not, so it is made last, over the new attestation. The record must be the
 * example or one built from it, whose attestation is the authority's Ed25519 example key.
 */
export function stampRecord(record: ConsentRecord, tokens: ReadonlyMap<string, (octets: Buffer) => string>): ConsentRecord {
  for (const { at, signature } of signaturesOf(record)) {
    const make = tokens.get(at);
    if (make !== undefined && at !== '/authority_attestation') signature.timestamp_token = make(signatureOctets(signature));
  }
  for (const event of record.state.events) {
    const version = event['version'];
    if ((event.type === 'issued' || event.type === 'version_added') && typeof version === 'number') {
      event.ref_digest = digest(record.agreements[version - 1]);
    }
  }
  attest(rechain(record));
  const make = tokens.get('/authority_attestation');
  if (make !== undefined) {
    record.authority_attestation.timestamp_token = make(signatureOctets(record.authority_attestation));
  }
  return record;
}
