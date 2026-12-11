// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { DecisionBadge, ExternalLink, VerdictCard } from '../src/components';

afterEach(cleanup);

describe('DecisionBadge', () => {
  it('shows the decision with a tone for colour-blind-safe styling', () => {
    render(<DecisionBadge decision="prohibited" />);
    const badge = screen.getByText('Prohibited');
    expect(badge.className).toContain('tone-bad');
  });
});

describe('ExternalLink', () => {
  it.each(['https://authority.example/records/1', 'HTTP://authority.example/', '/.well-known/hcs.xml'])('links to %s', (href) => {
    render(<ExternalLink href={href}>target</ExternalLink>);
    expect(screen.getByRole('link').getAttribute('href')).toBe(href);
  });

  // The address may come from an uploaded manifest.
  it.each(['javascript:alert(1)', ' javascript:alert(1)', 'java\nscript:alert(1)', 'data:text/html,x', '//other.example/', '/\\other.example/', '/\t/other.example/', '/\n\\other.example/', 'urn:uuid:1', ''])(
    'shows %j as text, not as a link',
    (href) => {
      render(<ExternalLink href={href}>target</ExternalLink>);
      expect(screen.queryByRole('link')).toBeNull();
      expect(screen.getByText('target')).toBeTruthy();
    },
  );
});

describe('VerdictCard', () => {
  it('shows the verdict, summary and warnings', () => {
    render(
      <VerdictCard
        verdict={{ status: 'licensed', summary: 'Licensed under lic_1 for hcs:ai-generate (image).', warnings: ['The payment transaction could not be found on devnet.'] }}
      />,
    );
    expect(screen.getByRole('heading', { name: 'Licensed' })).toBeTruthy();
    expect(screen.getByText(/Licensed under lic_1/)).toBeTruthy();
    expect(screen.getByText(/could not be found on devnet/)).toBeTruthy();
  });
});
