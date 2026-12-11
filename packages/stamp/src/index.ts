/**
 * Stamps licensed images with a C2PA manifest (via @contentauth/c2pa-node, pinned to 0.9.10) that
 * carries a CAWG consent assertion pointing at the Grantmark license record, plus the license
 * receipt. Signing uses test PKI only; outside Grantmark's verifier the signer shows as unknown.
 */

import { readFileSync } from 'node:fs';
import { Builder, Context, LocalSigner, Reader } from '@contentauth/c2pa-node';

export { placeholderPng } from './placeholder';

/** CAWG consent assertion label (consent 1.0 draft, content v0.21 and the proposed v0.22). */
export const CONSENT_LABEL = 'cawg.consent';
/** Grantmark's assertion that carries the license receipt (a provisional label). */
export const RECEIPT_LABEL = 'grantmark.receipt';
export const TRAINED_ALGORITHMIC_MEDIA = 'http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia';

export type StampMimeType = 'image/png' | 'image/jpeg' | 'image/webp';

export interface ConsentReference {
  readonly uri: string;
  readonly reference_type: 'consent_authority' | 'contract' | 'permission_record';
  readonly consent_domain: 'identity' | 'asset';
}

/**
 * The `cawg.consent` payload: the license record as consent authority and, when known, the HCS
 * declaration's canonical URI. The draft makes `bound_actor` mandatory for the identity domain:
 * a hashed URI to the participant's `cawg.identity` assertion. Grantmark does not produce that
 * assertion yet, so `bound_actor` is left out knowingly. There is no `supersedes_prior`: it is
 * optional in v0.21, and the proposed v0.22 removes it and leaves the order of consent records
 * to the referenced source.
 */
export function consentAssertion(licenseUrl: string, declarationUri?: string): { consent_references: ConsentReference[] } {
  const reference = (uri: string): ConsentReference => ({
    uri,
    reference_type: 'consent_authority',
    consent_domain: 'identity',
  });
  return { consent_references: [reference(licenseUrl), ...(declarationUri === undefined ? [] : [reference(declarationUri)])] };
}

export interface SigningMaterial {
  /** PEM certificate chain, leaf first, without the root. */
  readonly certificateChain: Uint8Array;
  /** PEM (PKCS#8) private key. */
  readonly privateKey: Uint8Array;
  /** PEM root certificates to trust when verifying. */
  readonly trustAnchors: string;
}

/** The public c2pa-rs test certificates in `fixtures/test-pki` (see its NOTICE). */
export function loadTestPki(folder: URL = new URL('../../../fixtures/test-pki/', import.meta.url)): SigningMaterial {
  return {
    certificateChain: readFileSync(new URL('es256-certs.pem', folder)),
    privateKey: readFileSync(new URL('es256-private-key.pem', folder)),
    trustAnchors: readFileSync(new URL('test-root-bundle.pem', folder), 'utf8'),
  };
}

export interface StampInput {
  readonly image: Uint8Array;
  readonly mimeType: StampMimeType;
  /** Public license record: the consent authority the assertion points to. */
  readonly licenseUrl: string;
  /** Canonical URI of the HCS declaration, if any. */
  readonly declarationUri?: string | undefined;
  /** The license receipt (a public JWS, not a bearer token). */
  readonly receipt?: string | undefined;
  readonly title?: string | undefined;
  /** `sidecar` leaves the image unchanged and returns a separate `.c2pa` manifest. */
  readonly mode?: 'embedded' | 'sidecar' | undefined;
}

export interface StampResult {
  readonly mode: 'embedded' | 'sidecar';
  /** The signed image, or the unchanged input in sidecar mode. */
  readonly image: Uint8Array;
  /** The C2PA manifest store bytes (`application/c2pa`). */
  readonly manifest: Uint8Array;
}

/** The image cannot be stamped as asked; the message says why, for whoever sent it. */
export class StampError extends Error {}

/** How c2pa-node 0.9.10 begins its errors about an image it cannot read. */
const UNREADABLE = /^(asset could not be parsed|failed to fill whole buffer|embedding error)/;

export class Stamper {
  private readonly signer: LocalSigner;

  /** Throws when the private key is not one for ES256. */
  constructor(signing: SigningMaterial) {
    this.signer = LocalSigner.newSigner(Buffer.from(signing.certificateChain), Buffer.from(signing.privateKey), 'es256');
  }

  /** Throws a `StampError` when the image is at fault. */
  async stamp(input: StampInput): Promise<StampResult> {
    const mode = input.mode ?? 'embedded';
    const assertions: { label: string; data: unknown; kind: 'Json'; created: true }[] = [
      { label: CONSENT_LABEL, data: consentAssertion(input.licenseUrl, input.declarationUri), kind: 'Json', created: true },
    ];
    if (input.receipt !== undefined) {
      assertions.push({ label: RECEIPT_LABEL, data: { receipt: input.receipt }, kind: 'Json', created: true });
    }

    // Thumbnails are off: they make the manifest about four times larger.
    const context = new Context({ builder: { generateC2paArchive: true, thumbnail: { enabled: false } } });
    const builder = await Builder.withJsonAsync(
      {
        claim_generator_info: [{ name: 'Grantmark', version: '0.1.0' }],
        title: input.title ?? 'image',
        assertions,
      } as Parameters<typeof Builder.withJsonAsync>[0],
      context,
    );
    builder.setIntent({ create: TRAINED_ALGORITHMIC_MEDIA } as Parameters<Builder['setIntent']>[0]);
    if (mode === 'sidecar') builder.setNoEmbed(true);

    const output: { buffer: Buffer | null } = { buffer: null };
    let manifest: Buffer;
    try {
      manifest = builder.sign(this.signer, { buffer: Buffer.from(input.image), mimeType: input.mimeType }, output);
    } catch (error) {
      if (error instanceof Error && UNREADABLE.test(error.message)) throw new StampError(`it does not read as ${input.mimeType}`, { cause: error });
      throw error;
    }
    const image = output.buffer === null ? input.image : new Uint8Array(output.buffer);
    // Before it signs, also for a sidecar, c2pa takes a manifest out of a PNG or JPEG and drops
    // octets after the end of a WebP. The sidecar is then for other octets than the image sent.
    if (mode === 'sidecar' && !Buffer.from(input.image).equals(image)) {
      throw new StampError('a sidecar would not cover it as it is, for example because it already carries a C2PA manifest; stamp it in embedded mode');
    }
    return { mode, image, manifest: new Uint8Array(manifest) };
  }
}

export interface StampReading {
  readonly found: boolean;
  readonly embedded?: boolean | undefined;
  /** `Invalid`, `Valid` (signature fine, signer not trusted) or `Trusted`. */
  readonly validationState?: string | undefined;
  readonly trusted: boolean;
  /** Validation failure codes of the active manifest. */
  readonly failures: readonly string[];
  readonly consent: readonly ConsentReference[];
  readonly receipt?: string | undefined;
  readonly digitalSourceType?: string | undefined;
  readonly title?: string | undefined;
  readonly signer?: { readonly issuer?: string | undefined; readonly commonName?: string | undefined; readonly time?: string | undefined } | undefined;
}

/** The parts of c2pa's report that this reader uses. Whoever signed chose the data of the assertions. */
interface ManifestJson {
  title?: string;
  assertions?: { label: string; data?: unknown }[];
  signature_info?: { issuer?: string; common_name?: string; time?: string };
}

const member = (value: unknown, name: string): unknown =>
  typeof value === 'object' && value !== null ? (value as Record<string, unknown>)[name] : undefined;
const textOf = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);
const listOf = (value: unknown): readonly unknown[] => (Array.isArray(value) ? (value as unknown[]) : []);

/** The consent references whose members are text; another entry is no reference and is left out. */
function consentReferences(data: unknown): ConsentReference[] {
  return listOf(member(data, 'consent_references')).flatMap((entry) => {
    const uri = textOf(member(entry, 'uri'));
    const type = textOf(member(entry, 'reference_type'));
    const domain = textOf(member(entry, 'consent_domain'));
    if (uri === undefined || type === undefined || domain === undefined) return [];
    return [{ uri, reference_type: type as ConsentReference['reference_type'], consent_domain: domain as ConsentReference['consent_domain'] }];
  });
}

/** Reads and validates a C2PA manifest, embedded or from sidecar bytes. */
export async function readStamp(input: {
  image: Uint8Array;
  mimeType: StampMimeType;
  manifest?: Uint8Array | undefined;
  trustAnchors?: string | undefined;
}): Promise<StampReading> {
  const notFound: StampReading = { found: false, trusted: false, failures: [], consent: [] };
  // The image comes from whoever calls /v1/verify, so the reader must not fetch the URLs it
  // names (a remote manifest, a certificate's OCSP responder): that would let the uploader
  // make the server send requests (SSRF). Both are on by default in c2pa-rs. The empty host
  // allow-list blocks any other fetch as well; the settings types do not list it yet.
  const offline = { remoteManifestFetch: false, ocspFetch: false };
  const noNetwork = { core: { allowedNetworkHosts: [] } } as {};
  const context =
    input.trustAnchors === undefined
      ? new Context({ ...noNetwork, verify: offline })
      : new Context({ ...noNetwork, verify: { ...offline, verifyTrust: true }, trust: { trustAnchors: input.trustAnchors } });
  const asset = { buffer: Buffer.from(input.image), mimeType: input.mimeType };

  let reader: Reader | null;
  try {
    reader =
      input.manifest === undefined
        ? await Reader.fromAsset(asset, context)
        : await Reader.fromManifestDataAndAsset(Buffer.from(input.manifest), asset, context);
  } catch {
    return notFound;
  }
  if (reader === null) return notFound;

  const store = reader.json() as unknown as {
    active_manifest?: string;
    manifests?: Record<string, ManifestJson>;
    validation_state?: string;
    validation_results?: { activeManifest?: { failure?: { code: string }[] } };
  };
  const manifest = store.active_manifest === undefined ? undefined : store.manifests?.[store.active_manifest];
  if (manifest === undefined) return notFound;

  const assertion = (label: string) => manifest.assertions?.find((a) => a.label === label)?.data;
  const actions = listOf(member(assertion('c2pa.actions.v2') ?? assertion('c2pa.actions'), 'actions'));
  const signature = manifest.signature_info;
  return {
    found: true,
    embedded: reader.isEmbedded(),
    validationState: store.validation_state,
    trusted: store.validation_state === 'Trusted',
    failures: store.validation_results?.activeManifest?.failure?.map((f) => f.code) ?? [],
    consent: consentReferences(assertion(CONSENT_LABEL)),
    receipt: textOf(member(assertion(RECEIPT_LABEL), 'receipt')),
    digitalSourceType: actions.map((action) => textOf(member(action, 'digitalSourceType'))).find((type) => type !== undefined),
    title: manifest.title,
    signer: signature && { issuer: signature.issuer, commonName: signature.common_name, time: signature.time },
  };
}
