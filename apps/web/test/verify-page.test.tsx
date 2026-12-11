// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import type { LicenseRecord, Verification } from '../src/api';
import { Details } from '../src/pages/Verify';

afterEach(cleanup);

const license = (amount: LicenseRecord['compensation']['amount']): LicenseRecord => ({
  license_id: 'lic_1',
  status: 'active',
  current_permission: { permitted: true },
  declaring_party: { hcrn: 'HCRN-0000-006E-N', declaration_url: '/v1/declarations/HCRN-0000-006E-N', rights_subject: { hcsi: 'HCSI-0000-0039-Z', record_url: '/x' } },
  grant: { usage: ['hcs:ai-generate'], subject_scope: ['image'], license: '<license/>' },
  compensation: { amount, payment: null },
  term: { valid_from: '2026-10-01T12:00:00Z', valid_until: '2026-10-31T12:00:00Z' },
  revocability: 'Not revocable.',
  binding: { subject: 'HCSI-0000-0039-Z', assets: [] },
  receipt_url: '/v1/licenses/lic_1/receipt',
});

const result = (of: LicenseRecord | null, payment: Verification['payment']): Verification => ({
  verdict: { status: 'licensed', summary: '', warnings: [] },
  license: of,
  receipt: { present: true, valid: true, matches_license: true },
  payment,
  checked_at: '2026-10-01T12:00:00Z',
});

describe('the payment on the Verify page', () => {
  const PRICE = { value: '5.00', currency: 'USD' } as NonNullable<LicenseRecord['compensation']['amount']>;

  it.each([
    ['Not checked', null],
    ['No payment (free license)', license(null)],
    ['No payment on record', license(PRICE)],
  ])('says "%s" when there is none to show', (text, of) => {
    render(<Details result={result(of, { on_chain: 'none' })} />);
    expect(screen.getByText(text)).toBeTruthy();
    expect(screen.queryByText('Verified on devnet')).toBeNull();
  });

  it('says that a payment was verified only when it was', () => {
    render(<Details result={result(license(PRICE), { on_chain: 'verified', transaction_signature: 'abcdefghijklmnop', explorer_url: 'https://explorer.solana.com/tx/abc' })} />);
    expect(screen.getByText('Verified on devnet')).toBeTruthy();
    cleanup();
    render(<Details result={result(license(PRICE), { on_chain: 'not_found' })} />);
    expect(screen.getByText('not found')).toBeTruthy();
  });
});
