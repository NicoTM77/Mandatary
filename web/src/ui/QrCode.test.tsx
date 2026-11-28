import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, test } from 'vitest';
import { ThemeProvider } from '../theme';
import { QrCode, qrPath } from './QrCode';
import { decodeRenderedQr } from './qrDecode';

afterEach(cleanup);

// Synthetic, never a real credential. Same shape the server writes (internal/auth/totp_uri.go).
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSW';
const uri = (account: string, extra = '') => `otpauth://totp/Mandatary:${account}?algorithm=SHA256&digits=6&issuer=Mandatary&period=30&secret=${SECRET}${extra}`;

const URIS = [uri('first-admin'), uri('alice'), uri('a.b_c-d'), uri('user@example.invalid'), uri('plus%2Btag@example.invalid'), uri('x'.repeat(64)), uri('A1', '&extra=' + 'y'.repeat(120))];

test.each(URIS)('the drawn symbol decodes back to exactly the enrollment URI (%s)', (value) => {
  render(<QrCode value={value} label="QR code for your authenticator key" />);
  const svg = screen.getByRole('img', { name: 'QR code for your authenticator key' });
  expect(decodeRenderedQr(svg)).toBe(value);
});

test('the decoded provisioning data is the manual setup: secret, issuer, account, algorithm, digits and period', () => {
  render(<QrCode value={uri('first-admin')} label="QR" />);
  const decoded = decodeRenderedQr(screen.getByRole('img', { name: 'QR' }));
  expect(decoded).not.toBeNull();
  const parsed = new URL(decoded as string);
  expect(parsed.protocol).toBe('otpauth:');
  expect(parsed.host).toBe('totp');
  expect(decodeURIComponent(parsed.pathname)).toBe('/Mandatary:first-admin');
  expect(Object.fromEntries(parsed.searchParams)).toEqual({ algorithm: 'SHA256', digits: '6', issuer: 'Mandatary', period: '30', secret: SECRET });
});

test('it is black on white with the standard four-module quiet zone, identical in the light and the dark theme', () => {
  const rendered: string[] = [];
  for (const initial of ['light', 'dark'] as const) {
    const { container, unmount } = render(
      <ThemeProvider initial={initial}>
        <QrCode value={uri('first-admin')} label="QR" />
      </ThemeProvider>,
    );
    expect(document.documentElement.dataset.theme).toBe(initial);
    const svg = container.querySelector('svg') as SVGElement;
    expect(svg.querySelector('rect')?.getAttribute('fill')).toBe('#ffffff');
    expect(svg.querySelector('path')?.getAttribute('fill')).toBe('#000000');
    // No theme token, currentColor, opacity or CSS variable reaches the symbol itself: the same pixels in both themes.
    expect(svg.querySelector('path')?.getAttribute('d')).toMatch(/^M\d/);
    expect(svg.innerHTML).not.toMatch(/currentColor|var\(|opacity|style=/);
    expect(decodeRenderedQr(svg)).toBe(uri('first-admin'));
    rendered.push(`${svg.getAttribute('viewBox')}|${svg.querySelector('rect')?.outerHTML}|${svg.querySelector('path')?.outerHTML}`);
    unmount();
  }
  expect(rendered[0]).toBe(rendered[1]);

  const symbol = qrPath(uri('first-admin')) as { size: number; path: string };
  const coordinates = Array.from(symbol.path.matchAll(/M(\d+) (\d+)h(\d+)v1h-\d+z/g), (m) => ({ x: Number(m[1]), y: Number(m[2]), w: Number(m[3]) }));
  expect(Math.min(...coordinates.map((c) => c.x))).toBeGreaterThanOrEqual(4);
  expect(Math.min(...coordinates.map((c) => c.y))).toBeGreaterThanOrEqual(4);
  expect(Math.max(...coordinates.map((c) => c.x + c.w))).toBeLessThanOrEqual(symbol.size - 4);
  expect(Math.max(...coordinates.map((c) => c.y + 1))).toBeLessThanOrEqual(symbol.size - 4);
});

test('the encoded text never reaches the DOM as text, an attribute or the accessible name', () => {
  const { container } = render(<QrCode value={uri('first-admin')} label="QR code for your authenticator key" />);
  expect(container.textContent).toBe('');
  for (const element of container.querySelectorAll('*')) {
    for (const attribute of Array.from(element.attributes)) {
      expect(`${attribute.name}=${attribute.value}`).not.toContain(SECRET);
      expect(`${attribute.name}=${attribute.value}`).not.toContain('otpauth');
    }
  }
  expect(screen.getByRole('img').getAttribute('aria-label')).not.toContain(SECRET);
});

test('it draws inline SVG only: no image element, data: URI, link or script', () => {
  const { container } = render(<QrCode value={uri('first-admin')} label="QR" />);
  expect(container.querySelector('img, image, a, script, foreignObject, use')).toBeNull();
  expect(container.innerHTML).not.toMatch(/data:|https?:|href=/);
});

test('text that cannot be encoded draws nothing instead of throwing', () => {
  expect(qrPath('x'.repeat(5000))).toBeNull();
  const { container } = render(<QrCode value={'x'.repeat(5000)} label="QR" />);
  expect(container.querySelector('svg')).toBeNull();
});

test('encoding is deterministic and pure: the same text gives the same symbol', () => {
  expect(qrPath(uri('first-admin'))).toEqual(qrPath(uri('first-admin')));
  expect(qrPath(uri('first-admin'))).not.toEqual(qrPath(uri('other')));
});
