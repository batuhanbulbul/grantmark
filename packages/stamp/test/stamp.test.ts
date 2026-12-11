import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { crc32 } from 'node:zlib';
import { Builder, Context, LocalSigner, Reader } from '@contentauth/c2pa-node';
import { describe, expect, it } from 'vitest';
import { consentAssertion, loadTestPki, readStamp, StampError, Stamper, TRAINED_ALGORITHMIC_MEDIA } from '../src/index';
import { placeholderPng } from '../src/placeholder';

const pki = loadTestPki();
const stamper = new Stamper(pki);
const PNG = placeholderPng(64, 48, 1);
const LICENSE_URL = 'https://grantmark.test/v1/licenses/lic_TEST';
const DECLARATION_URI = 'https://id.humanconsent.org/HCRN-0000-0068-F';

const stampInput = { image: PNG, mimeType: 'image/png' as const, licenseUrl: LICENSE_URL, declarationUri: DECLARATION_URI, receipt: 'header.payload.signature', title: 'placeholder.png' };

/** Changes one pixel byte in the first IDAT chunk and fixes its CRC: the PNG stays well-formed. */
function tamper(png: Uint8Array): Uint8Array {
  const copy = new Uint8Array(png);
  const view = new DataView(copy.buffer);
  for (let offset = 8; offset < copy.length; ) {
    const length = view.getUint32(offset);
    const type = new TextDecoder().decode(copy.subarray(offset + 4, offset + 8));
    if (type === 'IDAT') {
      const target = offset + 8 + length - 5;
      copy[target] = copy[target]! ^ 0xff;
      view.setUint32(offset + 8 + length, crc32(copy.subarray(offset + 4, offset + 8 + length)));
      return copy;
    }
    offset += 12 + length;
  }
  throw new Error('no IDAT chunk');
}

describe('placeholderPng', () => {
  it('writes a PNG of the requested size, different for each seed', () => {
    expect([...PNG.subarray(0, 8)]).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const view = new DataView(PNG.buffer, PNG.byteOffset);
    expect([view.getUint32(16), view.getUint32(20)]).toEqual([64, 48]);
    expect(placeholderPng(64, 48, 2)).not.toEqual(PNG);
  });
});

describe('consentAssertion (CAWG consent 1.0 draft, v0.21 and proposed v0.22)', () => {
  it('references the license record as the consent authority, and the declaration when known', () => {
    expect(consentAssertion(LICENSE_URL, DECLARATION_URI)).toStrictEqual({
      consent_references: [
        { uri: LICENSE_URL, reference_type: 'consent_authority', consent_domain: 'identity' },
        { uri: DECLARATION_URI, reference_type: 'consent_authority', consent_domain: 'identity' },
      ],
    });
    expect(consentAssertion(LICENSE_URL).consent_references).toHaveLength(1);
  });
});

describe('Stamper: embedded manifest', () => {
  it('signs the image and reads back as Trusted with the test roots', async () => {
    const result = await stamper.stamp(stampInput);
    expect(result.mode).toBe('embedded');
    expect(result.image).not.toEqual(PNG);
    expect(result.manifest.length).toBeGreaterThan(1000);
    expect(result.manifest.length).toBeLessThan(40_000); // no thumbnail

    const reading = await readStamp({ image: result.image, mimeType: 'image/png', trustAnchors: pki.trustAnchors });
    expect(reading).toMatchObject({
      found: true,
      embedded: true,
      validationState: 'Trusted',
      trusted: true,
      failures: [],
      receipt: 'header.payload.signature',
      digitalSourceType: TRAINED_ALGORITHMIC_MEDIA,
      title: 'placeholder.png',
    });
    expect(reading.consent).toEqual(consentAssertion(LICENSE_URL, DECLARATION_URI).consent_references);
    expect(reading.signer?.commonName).toBe('C2PA Signer');
  });

  it('is Valid but not trusted without the test roots, as third-party verifiers will see it', async () => {
    const result = await stamper.stamp(stampInput);
    const reading = await readStamp({ image: result.image, mimeType: 'image/png' });
    expect(reading.validationState).toBe('Valid');
    expect(reading.trusted).toBe(false);
    expect(reading.failures).toContain('signingCredential.untrusted');
  });

  it('detects changes to the image', async () => {
    const result = await stamper.stamp(stampInput);
    const reading = await readStamp({ image: tamper(result.image), mimeType: 'image/png', trustAnchors: pki.trustAnchors });
    expect(reading.validationState).toBe('Invalid');
    expect(reading.trusted).toBe(false);
    expect(reading.failures.some((code) => code.includes('mismatch'))).toBe(true);
  });
});

describe('Stamper: sidecar manifest', () => {
  it('leaves the image untouched and validates with the separate manifest', async () => {
    const result = await stamper.stamp({ ...stampInput, mode: 'sidecar' });
    expect(result.mode).toBe('sidecar');
    expect(result.image).toEqual(PNG);
    const reading = await readStamp({ image: PNG, mimeType: 'image/png', manifest: result.manifest, trustAnchors: pki.trustAnchors });
    expect(reading).toMatchObject({ found: true, embedded: false, validationState: 'Trusted', receipt: 'header.payload.signature' });
  });
});

/** An 8 x 8 lossless WebP. */
const WEBP = new Uint8Array(Buffer.from('UklGRh4AAABXRUJQVlA4TBEAAAAvB8ABAAdQlOIVuf+BiOh/AAA=', 'base64'));

describe('Stamper: an image that already carries a manifest', () => {
  it('gets a new one in embedded mode', async () => {
    const first = await stamper.stamp(stampInput);
    const again = await stamper.stamp({ ...stampInput, image: first.image, licenseUrl: `${LICENSE_URL}2` });
    const reading = await readStamp({ image: again.image, mimeType: 'image/png', trustAnchors: pki.trustAnchors });
    expect(reading).toMatchObject({ validationState: 'Trusted', consent: [{ uri: `${LICENSE_URL}2` }, {}] });
  });

  it('is refused for a sidecar that would not cover it', async () => {
    const { image } = await stamper.stamp(stampInput);
    const refused = stamper.stamp({ ...stampInput, image, mode: 'sidecar' });
    await expect(refused).rejects.toBeInstanceOf(StampError);
    await expect(refused).rejects.toThrow(/embedded mode/);
  });

  it('gets a sidecar that covers it when it is a WebP, which c2pa leaves as it is', async () => {
    const webp = { ...stampInput, mimeType: 'image/webp' as const };
    const { image } = await stamper.stamp({ ...webp, image: WEBP });
    const { manifest, image: unchanged } = await stamper.stamp({ ...webp, image, licenseUrl: `${LICENSE_URL}2`, mode: 'sidecar' });
    expect(unchanged).toEqual(image);
    const reading = await readStamp({ image, mimeType: 'image/webp', manifest, trustAnchors: pki.trustAnchors });
    expect(reading).toMatchObject({ validationState: 'Trusted', consent: [{ uri: `${LICENSE_URL}2` }, {}] });
  });

  it('is refused for a sidecar when c2pa would drop octets after its end', async () => {
    const image = Buffer.concat([WEBP, Buffer.from('after the end')]);
    await expect(stamper.stamp({ ...stampInput, mimeType: 'image/webp', image, mode: 'sidecar' })).rejects.toBeInstanceOf(StampError);
  });
});

describe('Stamper: whose fault an error is', () => {
  it.each(['embedded', 'sidecar'] as const)('blames an image it cannot read (%s)', async (mode) => {
    const images: [Uint8Array, 'image/png' | 'image/jpeg' | 'image/webp'][] = [
      [new Uint8Array(0), 'image/png'],
      [new Uint8Array(64), 'image/png'],
      [PNG.subarray(0, 60), 'image/png'],
      [PNG, 'image/jpeg'],
      [PNG, 'image/webp'],
      [WEBP.subarray(0, 16), 'image/webp'],
    ];
    for (const [image, mimeType] of images) {
      await expect(stamper.stamp({ ...stampInput, image, mimeType, mode }), `${image.length} octets as ${mimeType}`).rejects.toThrow(
        new StampError(`it does not read as ${mimeType}`),
      );
    }
  });

  it('refuses at once a key that is not one for ES256', () => {
    expect(() => new Stamper({ ...pki, privateKey: Buffer.from('no key') })).toThrow(/private key/);
  });

  it('does not blame the image for a key that is not the one of the certificate', async () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const other = new Stamper({ ...pki, privateKey: Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })) });
    const error = await other.stamp(stampInput).catch((reason: unknown) => reason);
    expect(error).toBeInstanceOf(Error);
    expect(error).not.toBeInstanceOf(StampError);
  });
});

describe('readStamp on a manifest whose assertions have other shapes', () => {
  /** A manifest signed with the public test key, saying whatever its maker likes. */
  async function signed(assertions: { label: string; data: unknown }[]): Promise<Uint8Array> {
    const context = new Context({ builder: { generateC2paArchive: true, thumbnail: { enabled: false } } });
    const definition = { claim_generator_info: [{ name: 'Other', version: '1' }], assertions: assertions.map((a) => ({ ...a, kind: 'Json', created: true })) };
    const builder = await Builder.withJsonAsync(definition as Parameters<typeof Builder.withJsonAsync>[0], context);
    builder.setIntent({ create: TRAINED_ALGORITHMIC_MEDIA } as Parameters<Builder['setIntent']>[0]);
    const signer = LocalSigner.newSigner(Buffer.from(pki.certificateChain), Buffer.from(pki.privateKey), 'es256');
    const output: { buffer: Buffer | null } = { buffer: null };
    builder.sign(signer, { buffer: Buffer.from(PNG), mimeType: 'image/png' }, output);
    return new Uint8Array(output.buffer!);
  }
  const good = { uri: LICENSE_URL, reference_type: 'consent_authority', consent_domain: 'identity' };

  it('keeps the references that are text and leaves out every other entry', async () => {
    const entries = [{ ...good, uri: 12345 }, null, 'text', { uri: LICENSE_URL }, { ...good, consent_domain: {} }, good];
    const reading = await readStamp({
      image: await signed([
        { label: 'cawg.consent', data: { consent_references: entries } },
        { label: 'grantmark.receipt', data: { receipt: { not: 'text' } } },
      ]),
      mimeType: 'image/png',
      trustAnchors: pki.trustAnchors,
    });
    expect(reading).toMatchObject({ found: true, trusted: true, consent: [good] });
    expect(reading.receipt).toBeUndefined();
  });

  it.each([[{ consent_references: 'none' }], [{ consent_references: { length: 1 } }], [{}]])('reads no reference from %j', async (data) => {
    const reading = await readStamp({ image: await signed([{ label: 'cawg.consent', data }]), mimeType: 'image/png', trustAnchors: pki.trustAnchors });
    expect(reading).toMatchObject({ found: true, consent: [] });
  });
});

describe('readStamp on an image without a manifest', () => {
  it('reports that nothing was found', async () => {
    expect(await readStamp({ image: PNG, mimeType: 'image/png', trustAnchors: pki.trustAnchors })).toMatchObject({ found: false, trusted: false });
  });

  it('reports unreadable input as not found instead of throwing', async () => {
    expect(await readStamp({ image: new Uint8Array([1, 2, 3]), mimeType: 'image/png' })).toMatchObject({ found: false });
  });
});

/** A signed PNG that carries no manifest, only the URL of a remote one. */
async function remoteManifestPng(url: string): Promise<Uint8Array> {
  const builder = await Builder.withJsonAsync(
    { claim_generator_info: [{ name: 'test', version: '0' }], title: 'remote.png', assertions: [] } as Parameters<typeof Builder.withJsonAsync>[0],
    new Context({ builder: { generateC2paArchive: true, thumbnail: { enabled: false } } }),
  );
  builder.setIntent({ create: TRAINED_ALGORITHMIC_MEDIA } as Parameters<Builder['setIntent']>[0]);
  builder.setNoEmbed(true);
  builder.setRemoteUrl(url);
  const signer = LocalSigner.newSigner(Buffer.from(pki.certificateChain), Buffer.from(pki.privateKey), 'es256');
  const output: { buffer: Buffer | null } = { buffer: null };
  builder.sign(signer, { buffer: Buffer.from(PNG), mimeType: 'image/png' }, output);
  return new Uint8Array(output.buffer!);
}

describe('readStamp on an image that names a remote manifest', () => {
  it('never fetches it, so an uploaded image cannot make the server send requests', async () => {
    let requests = 0;
    const server = createServer((_request, response) => {
      requests++;
      response.writeHead(404).end();
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/manifest.c2pa`;
      const image = await remoteManifestPng(url);
      expect(Buffer.from(image).includes(url)).toBe(true);
      for (const trustAnchors of [undefined, pki.trustAnchors]) {
        expect(await readStamp({ image, mimeType: 'image/png', trustAnchors })).toMatchObject({ found: false });
      }
      expect(requests).toBe(0);
      // Control: the c2pa defaults do fetch it, so the count above is meaningful.
      await Reader.fromAsset({ buffer: Buffer.from(image), mimeType: 'image/png' }, new Context()).catch(() => null);
      expect(requests).toBe(1);
    } finally {
      server.close();
    }
  });
});
